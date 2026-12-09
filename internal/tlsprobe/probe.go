// Package tlsprobe performs active TLS protocol, key exchange group, cipher suite,
// and certificate chain collection against a target host and port.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certutil"
	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
)

const (
	// DefaultTimeout is the default per-connection timeout for TLS probes.
	DefaultTimeout = 10 * time.Second
	// DefaultProbeDelay is the default polite delay between consecutive TLS probe connections.
	DefaultProbeDelay = 50 * time.Millisecond
	// maxProbeConcurrency bounds the number of concurrent TLS probe connections per Probe call.
	maxProbeConcurrency = 4
)

// Options configures TLS probing behavior.
type Options struct {
	// Timeout is the per-connection dial and handshake timeout (default 10s).
	Timeout time.Duration
	// ProbeDelay is the delay between consecutive probe connections.
	// Defaults to 50ms when DialContext is nil; set a negative value to disable delay,
	// or supply DialContext in tests where zero means no delay.
	ProbeDelay time.Duration
	// DialContext optionally overrides TCP dialing (useful for unit/integration tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// DefaultOptions returns Options populated with standard defaults.
func DefaultOptions() Options {
	return Options{
		Timeout:    DefaultTimeout,
		ProbeDelay: DefaultProbeDelay,
	}
}

// NegotiatedHandshake captures the parameters negotiated in the baseline TLS handshake.
type NegotiatedHandshake struct {
	Version                string `json:"version"`
	VersionID              uint16 `json:"version_id"`
	CipherSuite            string `json:"cipher_suite"`
	CipherSuiteID          uint16 `json:"cipher_suite_id"`
	KeyExchange            string `json:"key_exchange"`
	KeyExchangeID          uint16 `json:"key_exchange_id"`
	KeyExchangeCategory    string `json:"key_exchange_category"`
	HelloRetryRequest      bool   `json:"hello_retry_request"`
	ALPN                   string `json:"alpn,omitempty"`
	PeerIP                 string `json:"peer_ip,omitempty"`
	PeerCertCount          int    `json:"peer_cert_count"`
	LeafSignatureAlgorithm string `json:"leaf_signature_algorithm,omitempty"`
	LeafPublicKeyAlgorithm string `json:"leaf_public_key_algorithm,omitempty"`
}

// VersionProbe records the support status of a single TLS protocol version.
type VersionProbe struct {
	Version    string            `json:"version"`
	VersionID  uint16            `json:"version_id"`
	Status     model.ProbeStatus `json:"status"`
	Negotiated bool              `json:"negotiated"`
	Deprecated bool              `json:"deprecated"`
	Insecure   bool              `json:"insecure"`
	Error      string            `json:"error,omitempty"`
}

// GroupProbe records the support status of a TLS key exchange NamedGroup.
type GroupProbe struct {
	ID                uint16            `json:"id"`
	Name              string            `json:"name"`
	IANAName          string            `json:"iana_name,omitempty"`
	Category          string            `json:"category"`
	Standard          string            `json:"standard,omitempty"`
	PostQuantum       bool              `json:"post_quantum"`
	CNSA2Approved     bool              `json:"cnsa2_approved"`
	Status            model.ProbeStatus `json:"status"`
	Negotiated        bool              `json:"negotiated"`
	HelloRetryRequest bool              `json:"hello_retry_request"`
	Error             string            `json:"error,omitempty"`
}

// CipherProbe records the support status of a TLS cipher suite.
type CipherProbe struct {
	ID             uint16            `json:"id"`
	Name           string            `json:"name"`
	TLSVersion     string            `json:"tls_version"`
	AEAD           bool              `json:"aead"`
	ForwardSecrecy bool              `json:"forward_secrecy"`
	Weak           bool              `json:"weak"`
	Insecure       bool              `json:"insecure"`
	CNSA2Approved  bool              `json:"cnsa2_approved"`
	Status         model.ProbeStatus `json:"status"`
	Negotiated     bool              `json:"negotiated"`
	Error          string            `json:"error,omitempty"`
}

// CertSigSummary summarizes the signature and public key algorithms of a certificate in the peer chain.
type CertSigSummary struct {
	Position            int    `json:"position"`
	Role                string `json:"role"`
	Subject             string `json:"subject"`
	SignatureAlgorithm  string `json:"signature_algorithm"`
	SignatureCategory   string `json:"signature_category"`
	PublicKeyAlgorithm  string `json:"public_key_algorithm"`
	PublicKeyParameters string `json:"public_key_parameters,omitempty"`
	PublicKeyCategory   string `json:"public_key_category"`
}

// Result holds all raw observations collected by Probe.
type Result struct {
	Target                *target.Target       `json:"target"`
	ObservedAt            time.Time            `json:"observed_at"`
	Negotiated            *NegotiatedHandshake `json:"negotiated"`
	PeerCertificates      []*x509.Certificate  `json:"-"`
	CertificateAlgorithms []CertSigSummary     `json:"certificate_algorithms,omitempty"`
	Versions              []VersionProbe       `json:"versions"`
	KeyExchangeGroups     []GroupProbe         `json:"key_exchange_groups"`
	CipherSuites          []CipherProbe        `json:"cipher_suites"`
	ConnectionCount       int                  `json:"connection_count"`
	Limitations           []string             `json:"limitations,omitempty"`
	Errors                []string             `json:"errors,omitempty"`
}

var (
	baselineCurvePreferences = []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}

	pqGroups = []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
	}

	classicalGroups = []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}

	probedVersions = []uint16{
		tls.VersionTLS13,
		tls.VersionTLS12,
		tls.VersionTLS11,
		tls.VersionTLS10,
	}

	tls13CipherSuites = []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	}

	tls12ModernCipherSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}
)

// FetchCertificates opens a single baseline TLS connection to retrieve the negotiated
// handshake summary and peer certificate chain without running additional capability probes.
func FetchCertificates(ctx context.Context, tgt *target.Target, opts Options) (*NegotiatedHandshake, []*x509.Certificate, error) {
	if tgt == nil {
		return nil, nil, errors.New("target must not be nil")
	}
	opts = normalizeOptions(opts)

	state, peerIP, _, err := dialTLS(ctx, tgt.Address, baselineTLSConfig(tgt), opts)
	if err != nil {
		return nil, nil, fmt.Errorf("TLS handshake to %s failed: %w", tgt.Address, err)
	}

	negotiated := buildNegotiatedHandshake(state, peerIP)
	return negotiated, state.PeerCertificates, nil
}

// HandshakeSignatureLimitation documents that the TLS 1.3 CertificateVerify
// handshake signature scheme is not independently reported alongside certificate chain algorithms.
const HandshakeSignatureLimitation = "TLS 1.3 CertificateVerify handshake signature scheme is not independently reported; X.509 certificate public key and signature algorithms are observed directly from the certificate chain."

// Probe performs a bounded set of TLS probes against tgt to determine negotiated
// parameters, protocol version support, key exchange groups, cipher suites, and
// certificate chain algorithms.
func Probe(ctx context.Context, tgt *target.Target, opts Options) (*Result, error) {
	if tgt == nil {
		return nil, errors.New("target must not be nil")
	}
	opts = normalizeOptions(opts)
	now := time.Now().UTC()

	res := &Result{
		Target:     tgt,
		ObservedAt: now,
	}

	var connCount atomic.Int64

	// Step 1: Baseline negotiated handshake.
	connCount.Add(1)
	baselineState, peerIP, _, err := dialTLS(ctx, tgt.Address, baselineTLSConfig(tgt), opts)
	if err != nil {
		return nil, fmt.Errorf("baseline TLS handshake to %s failed: %w", tgt.Address, err)
	}

	res.Negotiated = buildNegotiatedHandshake(baselineState, peerIP)
	res.PeerCertificates = baselineState.PeerCertificates
	res.CertificateAlgorithms = extractCertSigSummaries(baselineState.PeerCertificates, now)

	serverName := sniForTarget(tgt)
	probeAddr := tgt.Address
	if opts.DialContext == nil && peerIP != "" && tgt.Port > 0 {
		probeAddr = net.JoinHostPort(peerIP, strconv.Itoa(tgt.Port))
	}

	sem := make(chan struct{}, maxProbeConcurrency)
	runBounded := func(wg *sync.WaitGroup, fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fn()
		}()
	}

	// Step 2: Protocol version probes (bounded concurrency, deterministic order).
	res.Versions = make([]VersionProbe, len(probedVersions))
	var versionWG sync.WaitGroup
	for i, ver := range probedVersions {
		i, ver := i, ver
		vInfo := cryptoalg.ClassifyVersion(ver)
		vp := VersionProbe{
			Version:    vInfo.Name,
			VersionID:  ver,
			Deprecated: vInfo.Deprecated,
			Insecure:   vInfo.Insecure,
		}

		if ver == baselineState.Version {
			vp.Status = model.ProbeSupported
			vp.Negotiated = true
			res.Versions[i] = vp
			continue
		}

		runBounded(&versionWG, func() {
			if err := sleepDelay(ctx, opts.ProbeDelay); err != nil {
				vp.Status = model.ProbeInconclusive
				vp.Error = err.Error()
				res.Versions[i] = vp
				return
			}

			cfg := &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: true, //nolint:gosec // Active TLS prober inspects untrusted/expired endpoints too.
				MinVersion:         ver,
				MaxVersion:         ver,
			}
			if ver == tls.VersionTLS13 {
				cfg.CurvePreferences = baselineCurvePreferences
			} else {
				cfg.CipherSuites = allCipherSuiteIDsForVersion(ver)
			}

			connCount.Add(1)
			cs, _, dialFailed, probeErr := dialTLS(ctx, probeAddr, cfg, opts)
			if probeErr == nil && cs.Version == ver {
				vp.Status = model.ProbeSupported
			} else if probeErr == nil {
				vp.Status = model.ProbeUnsupported
				vp.Error = fmt.Sprintf("server negotiated %s instead of %s", cryptoalg.ClassifyVersion(cs.Version).Name, vInfo.Name)
			} else {
				vp.Status = classifyHandshakeError(ctx, dialFailed, probeErr)
				vp.Error = formatProbeError(ctx, dialFailed, probeErr)
			}
			res.Versions[i] = vp
		})
	}
	versionWG.Wait()

	tls13Supported := false
	tls12Supported := false
	for _, vp := range res.Versions {
		if vp.Status == model.ProbeSupported {
			if vp.VersionID == tls.VersionTLS13 {
				tls13Supported = true
			} else if vp.VersionID == tls.VersionTLS12 {
				tls12Supported = true
			}
		}
	}

	// Steps 3-5: Key exchange groups, TLS 1.3 cipher suites, and TLS 1.2 cipher suites
	// run concurrently under the shared bounded worker semaphore while preserving
	// deterministic output ordering.
	var probeWG sync.WaitGroup

	// Step 3: Key exchange group probes.
	groupResults := make([]GroupProbe, len(pqGroups)+len(classicalGroups))
	if tls13Supported {
		allGroups := make([]tls.CurveID, 0, len(pqGroups)+len(classicalGroups))
		allGroups = append(allGroups, pqGroups...)
		allGroups = append(allGroups, classicalGroups...)

		for i, group := range allGroups {
			i, group := i, group
			if baselineState.Version == tls.VersionTLS13 && baselineState.CurveID == group {
				groupResults[i] = probeGroup(ctx, probeAddr, serverName, tls.VersionTLS13, group, baselineState, opts, &connCount)
				continue
			}
			runBounded(&probeWG, func() {
				groupResults[i] = probeGroup(ctx, probeAddr, serverName, tls.VersionTLS13, group, baselineState, opts, &connCount)
			})
		}
	} else {
		for i, group := range pqGroups {
			gInfo := cryptoalg.ClassifyGroup(group)
			groupResults[i] = GroupProbe{
				ID:            gInfo.ID,
				Name:          gInfo.Name,
				IANAName:      gInfo.IANAName,
				Category:      gInfo.Category,
				Standard:      gInfo.Standard,
				PostQuantum:   gInfo.PostQuantum,
				CNSA2Approved: gInfo.CNSA2Approved,
				Status:        model.ProbeUnsupported,
				Error:         "TLS 1.3 is required for post-quantum key exchange",
			}
		}

		if tls12Supported {
			for i, group := range classicalGroups {
				idx := len(pqGroups) + i
				group := group
				if baselineState.Version == tls.VersionTLS12 && baselineState.CurveID == group {
					groupResults[idx] = probeGroup(ctx, probeAddr, serverName, tls.VersionTLS12, group, baselineState, opts, &connCount)
					continue
				}
				runBounded(&probeWG, func() {
					groupResults[idx] = probeGroup(ctx, probeAddr, serverName, tls.VersionTLS12, group, baselineState, opts, &connCount)
				})
			}
		} else {
			for i, group := range classicalGroups {
				gInfo := cryptoalg.ClassifyGroup(group)
				groupResults[len(pqGroups)+i] = GroupProbe{
					ID:            gInfo.ID,
					Name:          gInfo.Name,
					IANAName:      gInfo.IANAName,
					Category:      gInfo.Category,
					Standard:      gInfo.Standard,
					PostQuantum:   gInfo.PostQuantum,
					CNSA2Approved: gInfo.CNSA2Approved,
					Status:        model.ProbeUnsupported,
					Error:         "TLS 1.2 or TLS 1.3 is required for key exchange group probing",
				}
			}
		}
	}

	// Step 4: TLS 1.3 cipher suite probing (raw minimal ClientHello).
	var tls13Results []CipherProbe
	if tls13Supported {
		tls13Results = make([]CipherProbe, len(tls13CipherSuites))
		for i, suiteID := range tls13CipherSuites {
			i, suiteID := i, suiteID
			cInfo := cryptoalg.ClassifyCipherSuite(suiteID)
			cp := cipherProbeFromInfo(cInfo, "TLS 1.3")

			if baselineState.Version == tls.VersionTLS13 && baselineState.CipherSuite == suiteID {
				cp.Status = model.ProbeSupported
				cp.Negotiated = true
				tls13Results[i] = cp
				continue
			}

			runBounded(&probeWG, func() {
				if err := sleepDelay(ctx, opts.ProbeDelay); err != nil {
					cp.Status = model.ProbeInconclusive
					cp.Error = err.Error()
					tls13Results[i] = cp
					return
				}
				connCount.Add(1)
				status, errMsg := probeTLS13CipherSuite(ctx, probeAddr, serverName, suiteID, opts)
				cp.Status = status
				cp.Error = errMsg
				tls13Results[i] = cp
			})
		}
	}

	// Step 5: TLS 1.2 cipher suite probing.
	var tls12ModernResults []CipherProbe
	var baselineExtra *CipherProbe
	var weakProbeResult *CipherProbe
	if tls12Supported {
		tls12ModernResults = make([]CipherProbe, len(tls12ModernCipherSuites))
		baselineRecorded := false
		for i, suiteID := range tls12ModernCipherSuites {
			i, suiteID := i, suiteID
			cInfo := cryptoalg.ClassifyCipherSuite(suiteID)
			cp := cipherProbeFromInfo(cInfo, "TLS 1.2")

			if baselineState.Version == tls.VersionTLS12 && baselineState.CipherSuite == suiteID {
				cp.Status = model.ProbeSupported
				cp.Negotiated = true
				baselineRecorded = true
				tls12ModernResults[i] = cp
				continue
			}

			runBounded(&probeWG, func() {
				if err := sleepDelay(ctx, opts.ProbeDelay); err != nil {
					cp.Status = model.ProbeInconclusive
					cp.Error = err.Error()
					tls12ModernResults[i] = cp
					return
				}
				cfg := &tls.Config{
					ServerName:         serverName,
					InsecureSkipVerify: true, //nolint:gosec
					MinVersion:         tls.VersionTLS12,
					MaxVersion:         tls.VersionTLS12,
					CipherSuites:       []uint16{suiteID},
				}
				connCount.Add(1)
				cs, _, dialFailed, probeErr := dialTLS(ctx, probeAddr, cfg, opts)
				if probeErr == nil && cs.CipherSuite == suiteID {
					cp.Status = model.ProbeSupported
				} else if probeErr == nil {
					cp.Status = model.ProbeUnsupported
					cp.Error = fmt.Sprintf("server selected %s instead of %s", tls.CipherSuiteName(cs.CipherSuite), cInfo.Name)
				} else {
					cp.Status = classifyHandshakeError(ctx, dialFailed, probeErr)
					cp.Error = formatProbeError(ctx, dialFailed, probeErr)
				}
				tls12ModernResults[i] = cp
			})
		}

		// Ensure baseline TLS 1.2 suite is represented even if outside the modern 6 list.
		baselineWeak := false
		if baselineState.Version == tls.VersionTLS12 && !baselineRecorded {
			cInfo := cryptoalg.ClassifyCipherSuite(baselineState.CipherSuite)
			cp := cipherProbeFromInfo(cInfo, "TLS 1.2")
			cp.Status = model.ProbeSupported
			cp.Negotiated = true
			baselineExtra = &cp
			baselineWeak = cInfo.Weak || cInfo.Insecure
		}

		// Single grouped weak/deprecated TLS 1.2 suite probe.
		if !baselineWeak {
			weakSuites := weakCipherSuiteIDsForTLS12()
			if len(weakSuites) > 0 {
				runBounded(&probeWG, func() {
					if err := sleepDelay(ctx, opts.ProbeDelay); err != nil {
						cp := CipherProbe{
							Name:       "Weak/Deprecated TLS 1.2 Suites (grouped)",
							TLSVersion: "TLS 1.2",
							Weak:       true,
							Status:     model.ProbeInconclusive,
							Error:      err.Error(),
						}
						weakProbeResult = &cp
						return
					}
					cfg := &tls.Config{
						ServerName:         serverName,
						InsecureSkipVerify: true, //nolint:gosec
						MinVersion:         tls.VersionTLS12,
						MaxVersion:         tls.VersionTLS12,
						CipherSuites:       weakSuites,
					}
					connCount.Add(1)
					cs, _, dialFailed, probeErr := dialTLS(ctx, probeAddr, cfg, opts)
					if probeErr == nil {
						cInfo := cryptoalg.ClassifyCipherSuite(cs.CipherSuite)
						cp := cipherProbeFromInfo(cInfo, "TLS 1.2")
						cp.Status = model.ProbeSupported
						weakProbeResult = &cp
					} else {
						status := classifyHandshakeError(ctx, dialFailed, probeErr)
						if status == model.ProbeInconclusive {
							cp := CipherProbe{
								Name:       "Weak/Deprecated TLS 1.2 Suites (grouped)",
								TLSVersion: "TLS 1.2",
								Weak:       true,
								Status:     model.ProbeInconclusive,
								Error:      formatProbeError(ctx, dialFailed, probeErr),
							}
							weakProbeResult = &cp
						}
					}
				})
			}
		}
	}

	probeWG.Wait()

	res.KeyExchangeGroups = groupResults
	if len(tls13Results) > 0 {
		res.CipherSuites = append(res.CipherSuites, tls13Results...)
	}
	if len(tls12ModernResults) > 0 {
		res.CipherSuites = append(res.CipherSuites, tls12ModernResults...)
	}
	if baselineExtra != nil {
		res.CipherSuites = append(res.CipherSuites, *baselineExtra)
	}
	if weakProbeResult != nil {
		res.CipherSuites = append(res.CipherSuites, *weakProbeResult)
	}
	if !tls12Supported && !tls13Supported {
		// Legacy-only server (e.g. TLS 1.0/1.1): record the baseline negotiated suite.
		cInfo := cryptoalg.ClassifyCipherSuite(baselineState.CipherSuite)
		vInfo := cryptoalg.ClassifyVersion(baselineState.Version)
		cp := cipherProbeFromInfo(cInfo, vInfo.Name)
		cp.Status = model.ProbeSupported
		cp.Negotiated = true
		res.CipherSuites = append(res.CipherSuites, cp)
	}

	res.ConnectionCount = int(connCount.Load())
	return res, nil
}

func probeGroup(
	ctx context.Context,
	address string,
	serverName string,
	tlsVersion uint16,
	group tls.CurveID,
	baseline tls.ConnectionState,
	opts Options,
	connCount *atomic.Int64,
) GroupProbe {
	gInfo := cryptoalg.ClassifyGroup(group)
	gp := GroupProbe{
		ID:            gInfo.ID,
		Name:          gInfo.Name,
		IANAName:      gInfo.IANAName,
		Category:      gInfo.Category,
		Standard:      gInfo.Standard,
		PostQuantum:   gInfo.PostQuantum,
		CNSA2Approved: gInfo.CNSA2Approved,
	}

	if baseline.Version == tlsVersion && baseline.CurveID == group {
		gp.Status = model.ProbeSupported
		gp.Negotiated = true
		gp.HelloRetryRequest = baseline.HelloRetryRequest
		return gp
	}

	if err := sleepDelay(ctx, opts.ProbeDelay); err != nil {
		gp.Status = model.ProbeInconclusive
		gp.Error = err.Error()
		return gp
	}

	cfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tlsVersion,
		MaxVersion:         tlsVersion,
		CurvePreferences:   []tls.CurveID{group},
	}

	connCount.Add(1)
	cs, _, dialFailed, err := dialTLS(ctx, address, cfg, opts)
	if err == nil && cs.CurveID == group {
		gp.Status = model.ProbeSupported
		gp.HelloRetryRequest = cs.HelloRetryRequest
	} else if err == nil {
		gp.Status = model.ProbeUnsupported
		gp.Error = fmt.Sprintf("server negotiated %s instead of %s", cryptoalg.ClassifyGroup(cs.CurveID).Name, gInfo.Name)
	} else {
		gp.Status = classifyHandshakeError(ctx, dialFailed, err)
		gp.Error = formatProbeError(ctx, dialFailed, err)
	}

	return gp
}

func baselineTLSConfig(tgt *target.Target) *tls.Config {
	return &tls.Config{
		ServerName:         sniForTarget(tgt),
		InsecureSkipVerify: true, //nolint:gosec // domobs inspects certificates separately in certanalysis.
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   baselineCurvePreferences,
		NextProtos:         []string{"h2", "http/1.1"},
	}
}

func sniForTarget(tgt *target.Target) string {
	if tgt == nil || tgt.IsIP {
		return ""
	}
	return tgt.ASCIIHost
}

func normalizeOptions(opts Options) Options {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.ProbeDelay < 0 {
		opts.ProbeDelay = 0
	} else if opts.ProbeDelay == 0 && opts.DialContext == nil {
		opts.ProbeDelay = DefaultProbeDelay
	}
	return opts
}

func dialRaw(ctx context.Context, address string, opts Options) (net.Conn, error) {
	if opts.DialContext != nil {
		return opts.DialContext(ctx, "tcp", address)
	}
	d := &net.Dialer{Timeout: opts.Timeout}
	return d.DialContext(ctx, "tcp", address)
}

func dialTLS(ctx context.Context, address string, cfg *tls.Config, opts Options) (tls.ConnectionState, string, bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	rawConn, err := dialRaw(probeCtx, address, opts)
	if err != nil {
		return tls.ConnectionState{}, "", true, err
	}

	peerIP := extractPeerIP(rawConn.RemoteAddr())

	// Set a safety-net deadline slightly beyond probeCtx so HandshakeContext
	// manages the handshake deadline cleanly without racing SetDeadline.
	if dl, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl.Add(500 * time.Millisecond))
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(opts.Timeout + 500*time.Millisecond))
	}

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		_ = rawConn.Close()
		return tls.ConnectionState{}, peerIP, false, err
	}

	state := tlsConn.ConnectionState()
	_ = tlsConn.Close()
	return state, peerIP, false, nil
}

func extractPeerIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

func buildNegotiatedHandshake(cs tls.ConnectionState, peerIP string) *NegotiatedHandshake {
	vInfo := cryptoalg.ClassifyVersion(cs.Version)
	cInfo := cryptoalg.ClassifyCipherSuite(cs.CipherSuite)
	gInfo := cryptoalg.ClassifyGroup(cs.CurveID)

	nh := &NegotiatedHandshake{
		Version:             vInfo.Name,
		VersionID:           cs.Version,
		CipherSuite:         cInfo.Name,
		CipherSuiteID:       cs.CipherSuite,
		KeyExchange:         gInfo.Name,
		KeyExchangeID:       uint16(cs.CurveID),
		KeyExchangeCategory: gInfo.Category,
		HelloRetryRequest:   cs.HelloRetryRequest,
		ALPN:                cs.NegotiatedProtocol,
		PeerIP:              peerIP,
		PeerCertCount:       len(cs.PeerCertificates),
	}

	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		sigInfo := cryptoalg.ClassifySignatureAlgorithm(leaf)
		pubInfo := cryptoalg.ClassifyPublicKey(leaf)
		nh.LeafSignatureAlgorithm = sigInfo.Name
		if pubInfo.Parameters != "" && pubInfo.Parameters != pubInfo.Algorithm {
			nh.LeafPublicKeyAlgorithm = fmt.Sprintf("%s (%s)", pubInfo.Algorithm, pubInfo.Parameters)
		} else {
			nh.LeafPublicKeyAlgorithm = pubInfo.Algorithm
		}
	}

	return nh
}

func extractCertSigSummaries(certs []*x509.Certificate, now time.Time) []CertSigSummary {
	if len(certs) == 0 {
		return nil
	}
	out := make([]CertSigSummary, 0, len(certs))
	for i, cert := range certs {
		rec := certutil.Extract(cert, now, false)
		if rec == nil {
			continue
		}
		role := rec.Role
		if i == 0 {
			role = "leaf"
		}
		out = append(out, CertSigSummary{
			Position:            i,
			Role:                role,
			Subject:             rec.Subject,
			SignatureAlgorithm:  rec.SignatureAlgorithm,
			SignatureCategory:   rec.SignatureCategory,
			PublicKeyAlgorithm:  rec.PublicKeyAlgorithm,
			PublicKeyParameters: rec.PublicKeyParameters,
			PublicKeyCategory:   rec.PublicKeyCategory,
		})
	}
	return out
}

func cipherProbeFromInfo(info cryptoalg.CipherSuiteInfo, tlsVersion string) CipherProbe {
	return CipherProbe{
		ID:             info.ID,
		Name:           info.Name,
		TLSVersion:     tlsVersion,
		AEAD:           info.AEAD,
		ForwardSecrecy: info.ForwardSecrecy,
		Weak:           info.Weak,
		Insecure:       info.Insecure,
		CNSA2Approved:  info.CNSA2Approved,
	}
}

func allCipherSuiteIDsForVersion(ver uint16) []uint16 {
	var ids []uint16
	seen := make(map[uint16]bool)
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, cs := range list {
			if seen[cs.ID] {
				continue
			}
			for _, sv := range cs.SupportedVersions {
				if sv == ver {
					ids = append(ids, cs.ID)
					seen[cs.ID] = true
					break
				}
			}
		}
	}
	return ids
}

func weakCipherSuiteIDsForTLS12() []uint16 {
	var ids []uint16
	seen := make(map[uint16]bool)
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, cs := range list {
			if seen[cs.ID] {
				continue
			}
			supportsTLS12 := false
			for _, sv := range cs.SupportedVersions {
				if sv == tls.VersionTLS12 {
					supportsTLS12 = true
					break
				}
			}
			if !supportsTLS12 {
				continue
			}
			info := cryptoalg.ClassifyCipherSuite(cs.ID)
			if info.Weak || info.Insecure {
				ids = append(ids, cs.ID)
				seen[cs.ID] = true
			}
		}
	}
	return ids
}

func classifyHandshakeError(ctx context.Context, dialFailed bool, err error) model.ProbeStatus {
	if err == nil {
		return model.ProbeSupported
	}
	if dialFailed {
		return model.ProbeInconclusive
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return model.ProbeInconclusive
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return model.ProbeInconclusive
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return model.ProbeUnsupported
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isConnReset(err) {
		return model.ProbeUnsupported
	}
	// Go crypto/tls returns unexported error strings for protocol/cipher/group mismatches.
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "tls:") || strings.Contains(msg, "remote error:") {
		return model.ProbeUnsupported
	}
	return model.ProbeInconclusive
}

func isConnReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func formatProbeError(ctx context.Context, dialFailed bool, err error) string {
	if err == nil {
		return ""
	}
	if !dialFailed && !errors.Is(ctx.Err(), context.Canceled) && isTimeoutError(err) {
		return "handshake timed out (server did not respond to probe)"
	}
	return err.Error()
}

func sleepDelay(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
