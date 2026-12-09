// Package certbundle manages downloading, caching, and parsing public CA
// certificate bundles (Mozilla CCADB roots and intermediates) as well as safe
// AIA (Authority Information Access) issuer certificate fetching.
package certbundle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Public CCADB bundle URLs.
const (
	MozillaRootsURL       = "https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites"
	CCADBIntermediatesURL = "https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV"
)

// Source identifiers for loaded certificates.
const (
	SourceMozillaRoots       = "mozilla-ccadb-roots"
	SourceCCADBIntermediates = "mozilla-ccadb-intermediates"
)

// Default settings and size/redirect limits.
const (
	DefaultCacheTTL    = 7 * 24 * time.Hour
	DefaultHTTPTimeout = 15 * time.Second

	maxRootsBytes         = 32 * 1024 * 1024 // 32 MiB
	maxIntermediatesBytes = 64 * 1024 * 1024 // 64 MiB
	maxAIABytes           = 1 * 1024 * 1024  // 1 MiB
	maxAIARedirects       = 3

	rootsCacheFile         = "mozilla-roots.pem"
	intermediatesCacheFile = "ccadb-intermediates.csv"
)

// BundleCert wraps a parsed X.509 certificate with provenance and trust metadata.
type BundleCert struct {
	Cert          *x509.Certificate
	Source        string
	TrustedAnchor bool
}

// SourceStatus describes the load outcome of an external certificate bundle source.
type SourceStatus struct {
	Name        string    `json:"name"`
	URL         string    `json:"url,omitempty"`
	Cached      bool      `json:"cached"`
	LoadedCount int       `json:"loaded_count"`
	LastUpdated time.Time `json:"last_updated,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// Options configures bundle loading, caching, and AIA fetching behavior.
type Options struct {
	CacheDir         string
	CacheTTL         time.Duration
	Refresh          bool
	Offline          bool
	FetchAIA         bool
	HTTPTimeout      time.Duration
	HTTPClient       *http.Client
	RootsURL         string
	IntermediatesURL string
}

// DefaultOptions returns Options populated with standard defaults.
func DefaultOptions() Options {
	return Options{
		CacheTTL:         DefaultCacheTTL,
		FetchAIA:         true,
		HTTPTimeout:      DefaultHTTPTimeout,
		RootsURL:         MozillaRootsURL,
		IntermediatesURL: CCADBIntermediatesURL,
	}
}

// Store holds loaded root and intermediate certificate bundles and trust pools.
type Store struct {
	Roots          []*BundleCert
	Intermediates  []*BundleCert
	RootPool       *x509.CertPool
	SystemRootPool *x509.CertPool
	Sources        []SourceStatus
	Warnings       []string
}

// AllCandidates returns a combined slice of all loaded roots and intermediates.
func (s *Store) AllCandidates() []*BundleCert {
	if s == nil {
		return nil
	}
	out := make([]*BundleCert, 0, len(s.Roots)+len(s.Intermediates))
	out = append(out, s.Roots...)
	out = append(out, s.Intermediates...)
	return out
}

// Load fetches or reads cached Mozilla CCADB root and intermediate bundles and
// loads the system root pool. Network or cache errors are recorded in Sources
// and Warnings without failing the overall call.
func Load(ctx context.Context, opts Options) *Store {
	store := &Store{}

	cacheDir := opts.CacheDir
	if cacheDir == "" {
		if base, err := os.UserCacheDir(); err == nil && base != "" {
			cacheDir = filepath.Join(base, "domobs", "bundles")
		} else if err != nil {
			store.Warnings = append(store.Warnings, fmt.Sprintf("unable to determine user cache directory: %v", err))
		}
	}

	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = DefaultCacheTTL
	}

	timeout := opts.HTTPTimeout
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}

	rootsURL := opts.RootsURL
	if rootsURL == "" {
		rootsURL = MozillaRootsURL
	}

	intermediatesURL := opts.IntermediatesURL
	if intermediatesURL == "" {
		intermediatesURL = CCADBIntermediatesURL
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}

	// Load system root pool (best-effort).
	if sysPool, err := x509.SystemCertPool(); err == nil {
		store.SystemRootPool = sysPool
	} else {
		store.Warnings = append(store.Warnings, fmt.Sprintf("system root pool unavailable: %v", err))
	}

	// Load Mozilla CCADB roots PEM.
	rootsStatus := SourceStatus{
		Name: SourceMozillaRoots,
		URL:  rootsURL,
	}
	rootsCachePath := ""
	if cacheDir != "" {
		rootsCachePath = filepath.Join(cacheDir, rootsCacheFile)
	}
	rootsData, rootsCached, rootsModTime, rootsWarn, rootsErr := loadBundleData(
		ctx, httpClient, rootsURL, rootsCachePath, cacheTTL, opts.Refresh, opts.Offline, maxRootsBytes,
	)
	if rootsWarn != "" {
		store.Warnings = append(store.Warnings, fmt.Sprintf("%s: %s", SourceMozillaRoots, rootsWarn))
	}
	if rootsErr != nil {
		rootsStatus.Error = rootsErr.Error()
		store.Warnings = append(store.Warnings, fmt.Sprintf("failed to load %s: %v", SourceMozillaRoots, rootsErr))
	} else {
		certs, skipped := ParsePEMBundle(rootsData, SourceMozillaRoots, true)
		store.Roots = certs
		rootsStatus.Cached = rootsCached
		rootsStatus.LoadedCount = len(certs)
		rootsStatus.LastUpdated = rootsModTime.UTC()
		if skipped > 0 {
			store.Warnings = append(store.Warnings, fmt.Sprintf("%s: skipped %d unparseable certificate(s)", SourceMozillaRoots, skipped))
		}
		if len(certs) > 0 {
			pool := x509.NewCertPool()
			for _, bc := range certs {
				pool.AddCert(bc.Cert)
			}
			store.RootPool = pool
		}
	}
	store.Sources = append(store.Sources, rootsStatus)

	// Load CCADB public intermediates CSV.
	intermStatus := SourceStatus{
		Name: SourceCCADBIntermediates,
		URL:  intermediatesURL,
	}
	intermCachePath := ""
	if cacheDir != "" {
		intermCachePath = filepath.Join(cacheDir, intermediatesCacheFile)
	}
	intermData, intermCached, intermModTime, intermWarn, intermErr := loadBundleData(
		ctx, httpClient, intermediatesURL, intermCachePath, cacheTTL, opts.Refresh, opts.Offline, maxIntermediatesBytes,
	)
	if intermWarn != "" {
		store.Warnings = append(store.Warnings, fmt.Sprintf("%s: %s", SourceCCADBIntermediates, intermWarn))
	}
	if intermErr != nil {
		intermStatus.Error = intermErr.Error()
		store.Warnings = append(store.Warnings, fmt.Sprintf("failed to load %s: %v", SourceCCADBIntermediates, intermErr))
	} else {
		certs, skipped, parseErr := ParseCCADBIntermediatesCSV(bytes.NewReader(intermData), SourceCCADBIntermediates)
		if parseErr != nil {
			intermStatus.Error = parseErr.Error()
			store.Warnings = append(store.Warnings, fmt.Sprintf("failed to parse %s: %v", SourceCCADBIntermediates, parseErr))
		} else {
			store.Intermediates = certs
			intermStatus.Cached = intermCached
			intermStatus.LoadedCount = len(certs)
			intermStatus.LastUpdated = intermModTime.UTC()
			if skipped > 0 {
				store.Warnings = append(store.Warnings, fmt.Sprintf("%s: skipped %d unparseable certificate(s)", SourceCCADBIntermediates, skipped))
			}
		}
	}
	store.Sources = append(store.Sources, intermStatus)

	return store
}

func loadBundleData(
	ctx context.Context,
	client *http.Client,
	bundleURL string,
	cachePath string,
	cacheTTL time.Duration,
	refresh bool,
	offline bool,
	maxBytes int64,
) (data []byte, fromCache bool, modTime time.Time, warning string, err error) {
	var cacheModTime time.Time
	var cacheExists bool

	if cachePath != "" {
		if info, statErr := os.Stat(cachePath); statErr == nil && !info.IsDir() {
			cacheExists = true
			cacheModTime = info.ModTime()
		}
	}

	// Use cache when offline (even if stale) or when fresh and not refreshing.
	if cacheExists && (offline || (!refresh && time.Since(cacheModTime) < cacheTTL)) {
		b, readErr := os.ReadFile(cachePath)
		if readErr == nil {
			if offline && time.Since(cacheModTime) >= cacheTTL {
				warning = "using stale cached bundle in offline mode"
			}
			return b, true, cacheModTime, warning, nil
		}
		warning = fmt.Sprintf("failed to read cached bundle: %v", readErr)
	}

	if offline {
		return nil, false, time.Time{}, warning, errors.New("offline mode enabled and no cached bundle available")
	}

	downloaded, dlErr := downloadBytes(ctx, client, bundleURL, maxBytes)
	if dlErr != nil {
		// Graceful fallback to stale cache if available.
		if cacheExists {
			if b, readErr := os.ReadFile(cachePath); readErr == nil {
				return b, true, cacheModTime, fmt.Sprintf("download failed (%v); fell back to cached bundle", dlErr), nil
			}
		}
		return nil, false, time.Time{}, warning, dlErr
	}

	now := time.Now().UTC()
	if cachePath != "" {
		if writeErr := writeFileAtomic(cachePath, downloaded); writeErr != nil {
			warning = fmt.Sprintf("downloaded bundle but failed to update cache: %v", writeErr)
		}
	}

	return downloaded, false, now, warning, nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "domobs/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http get: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds maximum size limit of %d bytes", maxBytes)
	}
	return data, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".bundle-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()

	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}

	cleanup = false
	return nil
}

// ParsePEMBundle decodes all CERTIFICATE PEM blocks from data into BundleCerts,
// deduplicating by certificate SHA-256 hash. It returns the parsed certificates
// and the count of CERTIFICATE blocks that failed to parse.
func ParsePEMBundle(data []byte, source string, trusted bool) ([]*BundleCert, int) {
	var certs []*BundleCert
	seen := make(map[string]struct{})
	skipped := 0

	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			skipped++
			continue
		}
		h := certSHA256Hex(cert.Raw)
		if _, exists := seen[h]; exists {
			continue
		}
		seen[h] = struct{}{}
		certs = append(certs, &BundleCert{
			Cert:          cert,
			Source:        source,
			TrustedAnchor: trusted,
		})
	}

	return certs, skipped
}

// ParseCCADBIntermediatesCSV parses the CCADB public intermediates CSV report,
// extracting PEM-encoded certificates from the "PEM Info" column. All returned
// certificates have TrustedAnchor set to false.
func ParseCCADBIntermediatesCSV(r io.Reader, source string) ([]*BundleCert, int, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true

	header, err := cr.Read()
	if err != nil {
		return nil, 0, fmt.Errorf("read CSV header: %w", err)
	}

	pemCol := -1
	for i, col := range header {
		clean := strings.TrimSpace(strings.TrimPrefix(col, "\ufeff"))
		if strings.EqualFold(clean, "PEM Info") {
			pemCol = i
			break
		}
	}
	if pemCol < 0 {
		return nil, 0, errors.New("CSV header missing required \"PEM Info\" column")
	}

	var certs []*BundleCert
	seen := make(map[string]struct{})
	skipped := 0

	for {
		rec, readErr := cr.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			skipped++
			continue
		}
		if pemCol >= len(rec) {
			continue
		}

		rawVal := strings.TrimSpace(rec[pemCol])
		rawVal = strings.Trim(rawVal, "'\"")
		rawVal = strings.TrimSpace(rawVal)
		if rawVal == "" {
			continue
		}

		parsed, bad := ParsePEMBundle([]byte(rawVal), source, false)
		skipped += bad
		if len(parsed) == 0 && bad == 0 {
			skipped++
			continue
		}
		for _, bc := range parsed {
			h := certSHA256Hex(bc.Cert.Raw)
			if _, exists := seen[h]; exists {
				continue
			}
			seen[h] = struct{}{}
			certs = append(certs, bc)
		}
	}

	return certs, skipped, nil
}

// FetchAIACert fetches an issuer certificate from an Authority Information
// Access (AIA) CA Issuers URL with SSRF protection, redirect limits, and body
// size limits. Returned certificates always have TrustedAnchor set to false.
func FetchAIACert(ctx context.Context, rawURL string, opts Options) ([]*BundleCert, error) {
	if err := validateAIAURL(rawURL); err != nil {
		return nil, err
	}

	timeout := opts.HTTPTimeout
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}

	client := opts.HTTPClient
	if client == nil {
		client = newSafeAIAClient(timeout)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create AIA request: %w", err)
	}
	req.Header.Set("User-Agent", "domobs/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch AIA URL %q: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("AIA URL %q returned HTTP %d", rawURL, resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAIABytes+1))
	if err != nil {
		return nil, fmt.Errorf("read AIA response from %q: %w", rawURL, err)
	}
	if int64(len(data)) > maxAIABytes {
		return nil, fmt.Errorf("AIA response from %q exceeds %d byte limit", rawURL, maxAIABytes)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("AIA response from %q is empty", rawURL)
	}

	source := "aia:" + rawURL

	// Try raw DER first (most common for AIA caIssuers).
	if cert, derErr := x509.ParseCertificate(data); derErr == nil {
		return []*BundleCert{{
			Cert:          cert,
			Source:        source,
			TrustedAnchor: false,
		}}, nil
	}

	// Fall back to PEM-encoded certificate(s).
	if certs, _ := ParsePEMBundle(data, source, false); len(certs) > 0 {
		return certs, nil
	}

	return nil, fmt.Errorf("AIA response from %q could not be parsed as DER or PEM X.509 certificate", rawURL)
}

func validateAIAURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid AIA URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported AIA URL scheme %q (only http and https are allowed)", u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("AIA URL %q is missing hostname", rawURL)
	}
	return nil
}

func newSafeAIAClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy:                 nil, // Avoid bypassing SSRF checks via proxy.
		DialContext:           safeDialContext(dialer),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxAIARedirects {
				return fmt.Errorf("AIA fetch exceeded maximum of %d redirects", maxAIARedirects)
			}
			if err := validateAIAURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}
}

func safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}

		// Direct IP literal check.
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if isBlockedIP(ip) {
				return nil, fmt.Errorf("SSRF protection blocked connection to non-public IP %s", ip)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}

		// Resolve DNS and validate every returned address before dialing.
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}

		for _, ip := range ips {
			if isBlockedIP(ip) {
				return nil, fmt.Errorf("SSRF protection blocked host %q resolving to non-public IP %s", host, ip)
			}
		}

		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This" network (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / Shared Address Space (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Limited Broadcast
	netip.MustParsePrefix("fc00::/7"),        // IPv6 Unique Local Address (ULA)
	netip.MustParsePrefix("100::/64"),        // IPv6 Discard-Only
	netip.MustParsePrefix("2001:db8::/32"),   // IPv6 Documentation
}

// isBlockedIP reports whether ip is a loopback, private, link-local, multicast,
// unspecified, CGNAT, ULA, or otherwise non-public address.
func isBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func certSHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
