package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
)

func generateTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startTestTLSServer(t *testing.T, cfg *tls.Config) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestProbeTLS13Server(t *testing.T) {
	cert := generateTestCert(t)
	addr, cleanup := startTestTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	defer cleanup()

	tgt, err := target.Parse(addr, 443)
	if err != nil {
		t.Fatalf("target.Parse: %v", err)
	}

	opts := Options{
		Timeout:    5 * time.Second,
		ProbeDelay: -1,
	}
	res, err := Probe(context.Background(), tgt, opts)
	if err != nil {
		t.Fatalf("Probe failed: %v", err)
	}

	if res.Negotiated == nil {
		t.Fatal("expected Negotiated to be non-nil")
	}
	if res.Negotiated.VersionID != tls.VersionTLS13 {
		t.Errorf("expected negotiated TLS 1.3, got %s (0x%04x)", res.Negotiated.Version, res.Negotiated.VersionID)
	}
	if res.Negotiated.ALPN != "h2" {
		t.Errorf("expected ALPN h2, got %q", res.Negotiated.ALPN)
	}
	if len(res.PeerCertificates) != 1 {
		t.Errorf("expected 1 peer cert, got %d", len(res.PeerCertificates))
	}
	if len(res.CertificateAlgorithms) != 1 {
		t.Errorf("expected 1 cert alg summary, got %d", len(res.CertificateAlgorithms))
	}

	// Verify all 3 TLS 1.3 cipher suites were detected as supported (including the 2 probed via raw ClientHello).
	tls13SupportedCiphers := 0
	for _, cp := range res.CipherSuites {
		if cp.TLSVersion == "TLS 1.3" && cp.Status == model.ProbeSupported {
			tls13SupportedCiphers++
		}
	}
	if tls13SupportedCiphers != 3 {
		t.Errorf("expected all 3 TLS 1.3 cipher suites supported, got %d (suites: %+v)", tls13SupportedCiphers, res.CipherSuites)
	}

	// Verify TLS 1.0 and TLS 1.1 are unsupported.
	for _, vp := range res.Versions {
		if (vp.VersionID == tls.VersionTLS10 || vp.VersionID == tls.VersionTLS11) && vp.Status != model.ProbeUnsupported {
			t.Errorf("expected %s unsupported, got %s (%s)", vp.Version, vp.Status, vp.Error)
		}
	}

	// Verify FetchCertificates works in a single handshake.
	neg, certs, err := FetchCertificates(context.Background(), tgt, opts)
	if err != nil {
		t.Fatalf("FetchCertificates failed: %v", err)
	}
	if neg.VersionID != tls.VersionTLS13 || len(certs) != 1 {
		t.Errorf("unexpected FetchCertificates result: neg=%+v len(certs)=%d", neg, len(certs))
	}

	// Verify no Go-internal strings leak into Limitations and Limitations is empty.
	if len(res.Limitations) != 0 {
		t.Errorf("expected empty Limitations, got %v", res.Limitations)
	}

	// Verify deterministic version ordering.
	if len(res.Versions) != len(probedVersions) {
		t.Fatalf("expected %d versions, got %d", len(probedVersions), len(res.Versions))
	}
	for i, ver := range probedVersions {
		if res.Versions[i].VersionID != ver {
			t.Errorf("Versions[%d] = 0x%04x, want 0x%04x", i, res.Versions[i].VersionID, ver)
		}
	}
}

func TestProbeTLS12OnlyServer(t *testing.T) {
	cert := generateTestCert(t)
	addr, cleanup := startTestTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	defer cleanup()

	tgt, err := target.Parse(addr, 443)
	if err != nil {
		t.Fatalf("target.Parse: %v", err)
	}

	res, err := Probe(context.Background(), tgt, Options{
		Timeout:    5 * time.Second,
		ProbeDelay: -1,
	})
	if err != nil {
		t.Fatalf("Probe failed: %v", err)
	}

	if res.Negotiated.VersionID != tls.VersionTLS12 {
		t.Errorf("expected negotiated TLS 1.2, got %s", res.Negotiated.Version)
	}

	for _, gp := range res.KeyExchangeGroups {
		if gp.PostQuantum && gp.Status != model.ProbeUnsupported {
			t.Errorf("expected PQ group %s unsupported on TLS 1.2-only server, got %s", gp.Name, gp.Status)
		}
	}
}

func TestProbeTLS13P521OnlyServer(t *testing.T) {
	cert := generateTestCert(t)
	addr, cleanup := startTestTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP521},
	})
	defer cleanup()

	tgt, err := target.Parse(addr, 443)
	if err != nil {
		t.Fatalf("target.Parse: %v", err)
	}

	res, err := Probe(context.Background(), tgt, Options{
		Timeout:    5 * time.Second,
		ProbeDelay: -1,
	})
	if err != nil {
		t.Fatalf("Probe failed: %v", err)
	}

	tls13SupportedCiphers := 0
	for _, cp := range res.CipherSuites {
		if cp.TLSVersion == "TLS 1.3" && cp.Status == model.ProbeSupported {
			tls13SupportedCiphers++
		}
	}
	if tls13SupportedCiphers != 3 {
		t.Errorf("expected all 3 TLS 1.3 cipher suites supported on P-521-only server, got %d (suites: %+v)", tls13SupportedCiphers, res.CipherSuites)
	}
}

func TestErrorClassificationAndFormatting(t *testing.T) {
	ctx := context.Background()

	// ECONNABORTED should be treated as unsupported in both classifiers.
	if got := classifyHandshakeError(ctx, false, syscall.ECONNABORTED); got != model.ProbeUnsupported {
		t.Errorf("classifyHandshakeError(ECONNABORTED) = %s, want unsupported", got)
	}
	if got := classifyRawProbeError(ctx, syscall.ECONNABORTED); got != model.ProbeUnsupported {
		t.Errorf("classifyRawProbeError(ECONNABORTED) = %s, want unsupported", got)
	}

	// Post-TCP-connect timeout should produce a concise user-friendly message.
	gotMsg := formatProbeError(ctx, false, context.DeadlineExceeded)
	if gotMsg != "handshake timed out (server did not respond to probe)" {
		t.Errorf("formatProbeError(timeout) = %q, want concise handshake timeout message", gotMsg)
	}

	// Dial failure should preserve the underlying error message.
	dialMsg := formatProbeError(ctx, true, context.DeadlineExceeded)
	if dialMsg != context.DeadlineExceeded.Error() {
		t.Errorf("formatProbeError(dialFailed) = %q, want %q", dialMsg, context.DeadlineExceeded.Error())
	}

	// HandshakeSignatureLimitation must not leak Go internals.
	lower := strings.ToLower(HandshakeSignatureLimitation)
	for _, forbidden := range []string{"crypto/tls", "connectionstate", "tls.config"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("HandshakeSignatureLimitation leaks Go internal %q: %q", forbidden, HandshakeSignatureLimitation)
		}
	}
}
