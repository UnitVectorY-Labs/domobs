package certbundle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func generateTestCertDER(t *testing.T, cn string, serial int64) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return der, pemBytes
}

func TestParsePEMBundle(t *testing.T) {
	_, pem1 := generateTestCertDER(t, "Root One", 1)
	_, pem2 := generateTestCertDER(t, "Root Two", 2)
	invalidCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-valid-der")})
	otherBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("ignored")})

	// Include duplicate of pem1, valid pem2, invalid CERTIFICATE block, and non-CERTIFICATE block.
	var data []byte
	data = append(data, pem1...)
	data = append(data, pem1...)
	data = append(data, invalidCert...)
	data = append(data, otherBlock...)
	data = append(data, pem2...)

	certs, skipped := ParsePEMBundle(data, SourceMozillaRoots, true)
	if len(certs) != 2 {
		t.Fatalf("len(certs) = %d, want 2", len(certs))
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1", skipped)
	}
	for _, bc := range certs {
		if bc.Source != SourceMozillaRoots {
			t.Errorf("Source = %q, want %q", bc.Source, SourceMozillaRoots)
		}
		if !bc.TrustedAnchor {
			t.Errorf("expected TrustedAnchor=true")
		}
	}
}

func TestParseCCADBIntermediatesCSV(t *testing.T) {
	_, pem1 := generateTestCertDER(t, "Interm One", 10)
	_, pem2 := generateTestCertDER(t, "Interm Two", 11)

	// Include UTF-8 BOM, single-quoted PEM (CCADB style), duplicate row, empty row, and invalid PEM row.
	csvContent := "\ufeffCA Owner,PEM Info,Status\n" +
		fmt.Sprintf("CA1,\"'%s'\",Active\n", strings.TrimSpace(string(pem1))) +
		fmt.Sprintf("CA1Dup,\"'%s'\",Active\n", strings.TrimSpace(string(pem1))) +
		"CAEmpty,\"\",Active\n" +
		"CABad,\"not-a-pem-block\",Active\n" +
		fmt.Sprintf("CA2,\"%s\",Active\n", strings.TrimSpace(string(pem2)))

	certs, skipped, err := ParseCCADBIntermediatesCSV(strings.NewReader(csvContent), SourceCCADBIntermediates)
	if err != nil {
		t.Fatalf("ParseCCADBIntermediatesCSV error: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("len(certs) = %d, want 2", len(certs))
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1", skipped)
	}
	for _, bc := range certs {
		if bc.TrustedAnchor {
			t.Errorf("intermediate %q must have TrustedAnchor == false", bc.Cert.Subject.CommonName)
		}
		if bc.Source != SourceCCADBIntermediates {
			t.Errorf("Source = %q, want %q", bc.Source, SourceCCADBIntermediates)
		}
	}

	t.Run("missing PEM Info column returns error", func(t *testing.T) {
		_, _, err := ParseCCADBIntermediatesCSV(strings.NewReader("CA Owner,Other\nFoo,Bar\n"), SourceCCADBIntermediates)
		if err == nil {
			t.Fatal("expected error for missing PEM Info column")
		}
	})
}

func TestLoadCachingRefreshOfflineAndErrors(t *testing.T) {
	_, rootPEM := generateTestCertDER(t, "Local Test Root", 100)
	_, intermPEM := generateTestCertDER(t, "Local Test Interm", 101)
	intermCSV := fmt.Sprintf("CA Owner,PEM Info\nTestCA,\"'%s'\"\n", strings.TrimSpace(string(intermPEM)))

	var rootHits atomic.Int32
	var intermHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/roots.pem":
			rootHits.Add(1)
			_, _ = w.Write(rootPEM)
		case "/intermediates.csv":
			intermHits.Add(1)
			_, _ = w.Write([]byte(intermCSV))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	baseOpts := Options{
		CacheDir:         cacheDir,
		CacheTTL:         time.Hour,
		HTTPTimeout:      5 * time.Second,
		HTTPClient:       srv.Client(),
		RootsURL:         srv.URL + "/roots.pem",
		IntermediatesURL: srv.URL + "/intermediates.csv",
	}

	// 1. Initial load fetches from server and populates cache.
	store1 := Load(context.Background(), baseOpts)
	if len(store1.Roots) != 1 || len(store1.Intermediates) != 1 {
		t.Fatalf("initial Load: roots=%d intermediates=%d, want 1 and 1", len(store1.Roots), len(store1.Intermediates))
	}
	if store1.RootPool == nil {
		t.Fatal("expected non-nil RootPool")
	}
	if len(store1.AllCandidates()) != 2 {
		t.Errorf("AllCandidates() = %d, want 2", len(store1.AllCandidates()))
	}
	if rootHits.Load() != 1 || intermHits.Load() != 1 {
		t.Errorf("initial hits = (%d, %d), want (1, 1)", rootHits.Load(), intermHits.Load())
	}
	if store1.Sources[0].Cached || store1.Sources[1].Cached {
		t.Errorf("expected initial load Cached=false, got %+v", store1.Sources)
	}

	// 2. Second load hits cache without hitting server.
	store2 := Load(context.Background(), baseOpts)
	if len(store2.Roots) != 1 || len(store2.Intermediates) != 1 {
		t.Fatalf("cached Load: roots=%d intermediates=%d, want 1 and 1", len(store2.Roots), len(store2.Intermediates))
	}
	if rootHits.Load() != 1 || intermHits.Load() != 1 {
		t.Errorf("expected cache hit (no new HTTP requests), got hits=(%d, %d)", rootHits.Load(), intermHits.Load())
	}
	if !store2.Sources[0].Cached || !store2.Sources[1].Cached {
		t.Errorf("expected Cached=true on second load, got %+v", store2.Sources)
	}

	// 3. Refresh=true forces re-fetch.
	refreshOpts := baseOpts
	refreshOpts.Refresh = true
	store3 := Load(context.Background(), refreshOpts)
	if rootHits.Load() != 2 || intermHits.Load() != 2 {
		t.Errorf("expected Refresh=true to re-fetch, got hits=(%d, %d)", rootHits.Load(), intermHits.Load())
	}
	if store3.Sources[0].Cached || store3.Sources[1].Cached {
		t.Errorf("expected Cached=false on refresh, got %+v", store3.Sources)
	}

	// 4. Offline=true reads cache only, even with unreachable URLs.
	offlineOpts := baseOpts
	offlineOpts.Offline = true
	offlineOpts.RootsURL = "http://127.0.0.1:1/unreachable"
	offlineOpts.IntermediatesURL = "http://127.0.0.1:1/unreachable"
	store4 := Load(context.Background(), offlineOpts)
	if len(store4.Roots) != 1 || len(store4.Intermediates) != 1 {
		t.Fatalf("offline cached Load: roots=%d intermediates=%d, want 1 and 1", len(store4.Roots), len(store4.Intermediates))
	}

	// 5. Offline=true with empty cache dir degrades gracefully with errors in Sources/Warnings.
	emptyOffline := baseOpts
	emptyOffline.CacheDir = t.TempDir()
	emptyOffline.Offline = true
	store5 := Load(context.Background(), emptyOffline)
	if len(store5.Roots) != 0 || len(store5.Intermediates) != 0 {
		t.Errorf("expected 0 certs on empty offline cache")
	}
	if store5.Sources[0].Error == "" || store5.Sources[1].Error == "" {
		t.Errorf("expected source errors on empty offline cache, got %+v", store5.Sources)
	}

	// 6. Network/HTTP error on uncached dir degrades gracefully.
	errOpts := baseOpts
	errOpts.CacheDir = t.TempDir()
	errOpts.RootsURL = srv.URL + "/missing"
	errOpts.IntermediatesURL = srv.URL + "/missing"
	store6 := Load(context.Background(), errOpts)
	if len(store6.Roots) != 0 || len(store6.Intermediates) != 0 {
		t.Errorf("expected 0 certs on 404")
	}
	if len(store6.Warnings) == 0 {
		t.Errorf("expected warnings on failed bundle fetch")
	}
}

func TestFetchAIACertSSRFRejection(t *testing.T) {
	tests := []struct {
		name       string
		rawURL     string
		wantErrSub string
	}{
		{name: "loopback IPv4", rawURL: "http://127.0.0.1/ca.crt", wantErrSub: "SSRF"},
		{name: "localhost", rawURL: "http://localhost/ca.crt", wantErrSub: "SSRF"},
		{name: "link-local metadata", rawURL: "http://169.254.169.254/latest/meta-data/", wantErrSub: "SSRF"},
		{name: "RFC1918 10/8", rawURL: "http://10.0.0.1/ca.crt", wantErrSub: "SSRF"},
		{name: "loopback IPv6", rawURL: "http://[::1]/ca.crt", wantErrSub: "SSRF"},
		{name: "file scheme", rawURL: "file:///etc/passwd", wantErrSub: "unsupported AIA URL scheme"},
		{name: "ftp scheme", rawURL: "ftp://example.com/ca.crt", wantErrSub: "unsupported AIA URL scheme"},
		{name: "missing hostname", rawURL: "http:///ca.crt", wantErrSub: "missing hostname"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certs, err := FetchAIACert(context.Background(), tc.rawURL, Options{HTTPTimeout: 2 * time.Second})
			if err == nil {
				t.Fatalf("FetchAIACert(%q) expected error, got %d certs", tc.rawURL, len(certs))
			}
			if !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Errorf("FetchAIACert(%q) error = %q, want substring %q", tc.rawURL, err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestFetchAIACertDERAndPEMNeverTrustedAnchor(t *testing.T) {
	der, pemBytes := generateTestCertDER(t, "AIA Issuer", 200)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/issuer.der":
			_, _ = w.Write(der)
		case "/issuer.pem":
			_, _ = w.Write(pemBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	opts := Options{
		HTTPTimeout: 5 * time.Second,
		HTTPClient:  srv.Client(),
	}

	for _, path := range []string{"/issuer.der", "/issuer.pem"} {
		t.Run(path, func(t *testing.T) {
			certs, err := FetchAIACert(context.Background(), srv.URL+path, opts)
			if err != nil {
				t.Fatalf("FetchAIACert(%s) error: %v", path, err)
			}
			if len(certs) != 1 {
				t.Fatalf("len(certs) = %d, want 1", len(certs))
			}
			if certs[0].TrustedAnchor {
				t.Errorf("AIA-fetched cert must NEVER have TrustedAnchor == true")
			}
			if !strings.HasPrefix(certs[0].Source, "aia:") {
				t.Errorf("Source = %q, want aia: prefix", certs[0].Source)
			}
		})
	}
}
