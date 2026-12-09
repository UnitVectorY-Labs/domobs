package certanalysis

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certbundle"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
)

type testPKI struct {
	now          time.Time
	rootKey      *ecdsa.PrivateKey
	rootCert     *x509.Certificate
	intermKey    *ecdsa.PrivateKey
	intermCert   *x509.Certificate
	leafKey      *ecdsa.PrivateKey
	leafCert     *x509.Certificate
	mozillaRoots *x509.CertPool
	target       *target.Target
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	rootCert := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-365 * 24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 1, 1, 1},
	}, nil, &rootKey.PublicKey, rootKey)

	intermKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("interm key: %v", err)
	}
	intermCert := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             now.Add(-180 * 24 * time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{2, 2, 2, 2},
		AuthorityKeyId:        []byte{1, 1, 1, 1},
	}, rootCert, &intermKey.PublicKey, rootKey)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafCert := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "app.example.com"},
		DNSNames:              []string{"app.example.com"},
		NotBefore:             now.Add(-30 * 24 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          []byte{3, 3, 3, 3},
		AuthorityKeyId:        []byte{2, 2, 2, 2},
	}, intermCert, &leafKey.PublicKey, intermKey)

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	tgt, err := target.Parse("app.example.com", 443)
	if err != nil {
		t.Fatalf("target.Parse: %v", err)
	}

	return &testPKI{
		now:          now,
		rootKey:      rootKey,
		rootCert:     rootCert,
		intermKey:    intermKey,
		intermCert:   intermCert,
		leafKey:      leafKey,
		leafCert:     leafCert,
		mozillaRoots: pool,
		target:       tgt,
	}
}

func createCert(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func hasFinding(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestAnalyzeValidChainWithoutRoot(t *testing.T) {
	pki := newTestPKI(t)
	report := Analyze(context.Background(), Input{
		Target:       pki.target,
		ObservedAt:   pki.now,
		Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert},
		Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
		MozillaRoots: pki.mozillaRoots,
		SystemRoots:  pki.mozillaRoots,
	})

	if !report.Trust.HostnameValid {
		t.Errorf("expected HostnameValid=true, err=%s", report.Trust.HostnameError)
	}
	if !report.Trust.PresentedChainOnlyTrusted {
		t.Error("expected PresentedChainOnlyTrusted=true")
	}
	if !report.Trust.MozillaTrusted || !report.Trust.SystemTrusted {
		t.Errorf("expected MozillaTrusted and SystemTrusted true, got %+v", report.Trust)
	}
	if len(report.ReconstructedPaths) != 1 || !report.ReconstructedPaths[0].Complete {
		t.Fatalf("expected 1 complete reconstructed path, got %+v", report.ReconstructedPaths)
	}
	// Absence of root in presented chain must NOT produce any findings.
	if len(report.Findings) != 0 {
		t.Errorf("expected 0 findings for valid leaf+intermediate chain, got %+v", report.Findings)
	}
}

func TestAnalyzeMissingIntermediateReconstructed(t *testing.T) {
	pki := newTestPKI(t)
	report := Analyze(context.Background(), Input{
		Target:     pki.target,
		ObservedAt: pki.now,
		Presented:  []*x509.Certificate{pki.leafCert},
		Candidates: []*certbundle.BundleCert{
			{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true},
			{Cert: pki.intermCert, Source: certbundle.SourceCCADBIntermediates, TrustedAnchor: false},
		},
		MozillaRoots: pki.mozillaRoots,
	})

	if report.Trust.PresentedChainOnlyTrusted {
		t.Error("expected PresentedChainOnlyTrusted=false when intermediate omitted")
	}
	if !report.Trust.MozillaTrusted {
		t.Errorf("expected MozillaTrusted=true via reconstructed intermediate, err=%s", report.Trust.MozillaError)
	}
	if !hasFinding(report.Findings, "CERT_MISSING_INTERMEDIATE") {
		t.Errorf("expected CERT_MISSING_INTERMEDIATE finding, got %+v", report.Findings)
	}
	if len(report.ReconstructedPaths) != 1 || !report.ReconstructedPaths[0].UsesExternalCerts {
		t.Errorf("expected reconstructed path to mark UsesExternalCerts=true")
	}
}

func TestAnalyzeUnnecessaryRoot(t *testing.T) {
	pki := newTestPKI(t)
	report := Analyze(context.Background(), Input{
		Target:       pki.target,
		ObservedAt:   pki.now,
		Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert, pki.rootCert},
		Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
		MozillaRoots: pki.mozillaRoots,
	})

	if !hasFinding(report.Findings, "CERT_UNNECESSARY_ROOT") {
		t.Errorf("expected CERT_UNNECESSARY_ROOT finding, got %+v", report.Findings)
	}
}

func TestAnalyzeExpiredAndNotYetValidLeaf(t *testing.T) {
	pki := newTestPKI(t)

	t.Run("expired leaf", func(t *testing.T) {
		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.leafCert.NotAfter.Add(24 * time.Hour),
			Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert},
			Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
			MozillaRoots: pki.mozillaRoots,
		})
		if !hasFinding(report.Findings, "CERT_EXPIRED") {
			t.Errorf("expected CERT_EXPIRED finding, got %+v", report.Findings)
		}
	})

	t.Run("not-yet-valid leaf", func(t *testing.T) {
		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.leafCert.NotBefore.Add(-24 * time.Hour),
			Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert},
			Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
			MozillaRoots: pki.mozillaRoots,
		})
		if !hasFinding(report.Findings, "CERT_NOT_YET_VALID") {
			t.Errorf("expected CERT_NOT_YET_VALID finding, got %+v", report.Findings)
		}
	})
}

func TestAnalyzeHostnameMismatch(t *testing.T) {
	pki := newTestPKI(t)
	wrongTarget, _ := target.Parse("other.example.com", 443)

	report := Analyze(context.Background(), Input{
		Target:       wrongTarget,
		ObservedAt:   pki.now,
		Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert},
		Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
		MozillaRoots: pki.mozillaRoots,
	})

	if report.Trust.HostnameValid {
		t.Error("expected HostnameValid=false")
	}
	if !hasFinding(report.Findings, "CERT_HOSTNAME_MISMATCH") {
		t.Errorf("expected CERT_HOSTNAME_MISMATCH finding, got %+v", report.Findings)
	}
}

func TestAnalyzeDuplicateAndUnexpectedOrder(t *testing.T) {
	pki := newTestPKI(t)

	t.Run("duplicate certificate", func(t *testing.T) {
		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.now,
			Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert, pki.intermCert},
			Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
			MozillaRoots: pki.mozillaRoots,
		})
		if !hasFinding(report.Findings, "CERT_DUPLICATE") {
			t.Errorf("expected CERT_DUPLICATE finding, got %+v", report.Findings)
		}
	})

	t.Run("unexpected order (intermediate before leaf)", func(t *testing.T) {
		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.now,
			Presented:    []*x509.Certificate{pki.intermCert, pki.leafCert},
			Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
			MozillaRoots: pki.mozillaRoots,
		})
		if !hasFinding(report.Findings, "CERT_UNEXPECTED_ORDER") {
			t.Errorf("expected CERT_UNEXPECTED_ORDER finding, got %+v", report.Findings)
		}
	})
}

func TestAnalyzeCrossSignedAlternativePaths(t *testing.T) {
	pki := newTestPKI(t)

	// Create a second root CA and cross-sign the SAME intermediate subject & public key.
	root2Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("root2 key: %v", err)
	}
	root2Cert := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Legacy Root CA"},
		NotBefore:             pki.now.Add(-365 * 24 * time.Hour),
		NotAfter:              pki.now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{9, 9, 9, 9},
	}, nil, &root2Key.PublicKey, root2Key)

	crossInterm := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(20),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             pki.now.Add(-180 * 24 * time.Hour),
		NotAfter:              pki.now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{2, 2, 2, 2},
		AuthorityKeyId:        []byte{9, 9, 9, 9},
	}, root2Cert, &pki.intermKey.PublicKey, root2Key)

	pool := x509.NewCertPool()
	pool.AddCert(pki.rootCert)
	pool.AddCert(root2Cert)

	report := Analyze(context.Background(), Input{
		Target:     pki.target,
		ObservedAt: pki.now,
		Presented:  []*x509.Certificate{pki.leafCert, pki.intermCert},
		Candidates: []*certbundle.BundleCert{
			{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true},
			{Cert: root2Cert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true},
			{Cert: crossInterm, Source: certbundle.SourceCCADBIntermediates, TrustedAnchor: false},
		},
		MozillaRoots: pool,
	})

	if len(report.ReconstructedPaths) < 2 {
		t.Fatalf("expected >= 2 reconstructed paths for cross-signed intermediate, got %d", len(report.ReconstructedPaths))
	}
	foundCross := false
	for _, p := range report.ReconstructedPaths {
		if p.HasCrossSigned {
			foundCross = true
			break
		}
	}
	if !foundCross {
		t.Errorf("expected HasCrossSigned == true on reconstructed paths, got %+v", report.ReconstructedPaths)
	}
}

func TestAnalyzeSelfSignedUntrusted(t *testing.T) {
	pki := newTestPKI(t)
	selfKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("self key: %v", err)
	}
	selfLeaf := createCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(50),
		Subject:      pkix.Name{CommonName: "app.example.com"},
		DNSNames:     []string{"app.example.com"},
		NotBefore:    pki.now.Add(-time.Hour),
		NotAfter:     pki.now.Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, nil, &selfKey.PublicKey, selfKey)

	report := Analyze(context.Background(), Input{
		Target:       pki.target,
		ObservedAt:   pki.now,
		Presented:    []*x509.Certificate{selfLeaf},
		MozillaRoots: pki.mozillaRoots,
	})

	if report.Trust.MozillaTrusted {
		t.Error("expected self-signed cert to be untrusted")
	}
	if !hasFinding(report.Findings, "CERT_UNTRUSTED_CHAIN") {
		t.Errorf("expected CERT_UNTRUSTED_CHAIN finding, got %+v", report.Findings)
	}
}

func TestAnalyzeInvalidSigningRelationship(t *testing.T) {
	pki := newTestPKI(t)

	// Create a rogue intermediate with the exact same Subject DN and SKI as pki.intermCert,
	// but backed by a different keypair so leafCert's signature will NOT verify under it.
	rogueKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("rogue key: %v", err)
	}
	rogueInterm := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             pki.now.Add(-180 * 24 * time.Hour),
		NotAfter:              pki.now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{2, 2, 2, 2},
	}, nil, &rogueKey.PublicKey, rogueKey)

	report := Analyze(context.Background(), Input{
		Target:       pki.target,
		ObservedAt:   pki.now,
		Presented:    []*x509.Certificate{pki.leafCert, rogueInterm},
		MozillaRoots: pki.mozillaRoots,
	})

	if !hasFinding(report.Findings, "CERT_INVALID_SIGNATURE") {
		t.Errorf("expected CERT_INVALID_SIGNATURE finding, got %+v", report.Findings)
	}
	// Reconstruction must reject rogueInterm and report an incomplete path.
	if len(report.ReconstructedPaths) != 1 || report.ReconstructedPaths[0].Complete {
		t.Errorf("expected incomplete reconstructed path when rogue issuer fails signature check, got %+v", report.ReconstructedPaths)
	}
}

func TestAnalyzeWeakPublicKeyRSA1024(t *testing.T) {
	pki := newTestPKI(t)
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa 1024: %v", err)
	}
	weakLeaf := createCert(t, &x509.Certificate{
		SerialNumber:   big.NewInt(88),
		Subject:        pkix.Name{CommonName: "app.example.com"},
		DNSNames:       []string{"app.example.com"},
		NotBefore:      pki.now.Add(-24 * time.Hour),
		NotAfter:       pki.now.Add(90 * 24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: pki.intermCert.SubjectKeyId,
	}, pki.intermCert, &weakKey.PublicKey, pki.intermKey)

	report := Analyze(context.Background(), Input{
		Target:       pki.target,
		ObservedAt:   pki.now,
		Presented:    []*x509.Certificate{weakLeaf, pki.intermCert},
		Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
		MozillaRoots: pki.mozillaRoots,
	})

	if !hasFinding(report.Findings, "CERT_WEAK_PUBLIC_KEY") {
		t.Errorf("expected CERT_WEAK_PUBLIC_KEY finding, got %+v", report.Findings)
	}
}

func TestAnalyzeAIAFallbackFetch(t *testing.T) {
	pki := newTestPKI(t)

	// Leaf with AIA caIssuers URL pointing to missing intermediate.
	aiaLeaf := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "app.example.com"},
		DNSNames:              []string{"app.example.com"},
		NotBefore:             pki.now.Add(-24 * time.Hour),
		NotAfter:              pki.now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId:        pki.intermCert.SubjectKeyId,
		IssuingCertificateURL: []string{"http://aia.example.com/interm.crt"},
	}, pki.intermCert, &pki.leafKey.PublicKey, pki.intermKey)

	fetchCalled := false
	report := Analyze(context.Background(), Input{
		Target:       pki.target,
		ObservedAt:   pki.now,
		Presented:    []*x509.Certificate{aiaLeaf},
		Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
		MozillaRoots: pki.mozillaRoots,
		FetchAIA: func(_ context.Context, rawURL string) ([]*certbundle.BundleCert, error) {
			fetchCalled = true
			if rawURL != "http://aia.example.com/interm.crt" {
				t.Errorf("unexpected AIA URL %q", rawURL)
			}
			return []*certbundle.BundleCert{{
				Cert:          pki.intermCert,
				Source:        "aia:" + rawURL,
				TrustedAnchor: false,
			}}, nil
		},
	})

	if !fetchCalled {
		t.Fatal("expected FetchAIA callback to be invoked")
	}
	if !report.Trust.MozillaTrusted {
		t.Errorf("expected MozillaTrusted=true after AIA fetch, err=%s", report.Trust.MozillaError)
	}
	if report.Trust.PresentedChainOnlyTrusted {
		t.Error("expected PresentedChainOnlyTrusted=false")
	}
	if !hasFinding(report.Findings, "CERT_MISSING_INTERMEDIATE") {
		t.Errorf("expected CERT_MISSING_INTERMEDIATE finding")
	}
}

func TestAnalyzeValidCrossSignedChainNotIncomplete(t *testing.T) {
	pki := newTestPKI(t)

	// Legacy root (not in Mozilla trust store) that cross-signs pki.rootCert's key/subject.
	legacyRootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("legacyRoot key: %v", err)
	}
	legacyRootCert := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Legacy Retired Root CA"},
		NotBefore:             pki.now.Add(-365 * 24 * time.Hour),
		NotAfter:              pki.now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{10, 10, 10, 10},
	}, nil, &legacyRootKey.PublicKey, legacyRootKey)

	// Cross-signed version of pki.rootCert (presented by server as intermediate [2]).
	crossSignedRoot := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             pki.now.Add(-180 * 24 * time.Hour),
		NotAfter:              pki.now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 1, 1, 1},
		AuthorityKeyId:        []byte{10, 10, 10, 10},
	}, legacyRootCert, &pki.rootKey.PublicKey, legacyRootKey)

	// Alternate trusted root + external CCADB cross-signed intermediate for pki.intermCert.
	altRootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("altRoot key: %v", err)
	}
	altRootCert := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(102),
		Subject:               pkix.Name{CommonName: "Alternate Trusted Root CA"},
		NotBefore:             pki.now.Add(-365 * 24 * time.Hour),
		NotAfter:              pki.now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{11, 11, 11, 11},
	}, nil, &altRootKey.PublicKey, altRootKey)

	altInterm := createCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(103),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             pki.now.Add(-180 * 24 * time.Hour),
		NotAfter:              pki.now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{2, 2, 2, 2},
		AuthorityKeyId:        []byte{11, 11, 11, 11},
	}, altRootCert, &pki.intermKey.PublicKey, altRootKey)

	pool := x509.NewCertPool()
	pool.AddCert(pki.rootCert)
	pool.AddCert(altRootCert)

	candidates := []*certbundle.BundleCert{
		{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true},
		{Cert: altRootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true},
		{Cert: altInterm, Source: certbundle.SourceCCADBIntermediates, TrustedAnchor: false},
	}

	t.Run("valid cross-signed chain with alternate external path", func(t *testing.T) {
		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.now,
			Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert, crossSignedRoot},
			Candidates:   candidates,
			MozillaRoots: pool,
			SystemRoots:  pool,
		})

		if !report.Trust.PresentedChainOnlyTrusted {
			t.Errorf("expected PresentedChainOnlyTrusted=true, got %+v", report.Trust)
		}
		if hasFinding(report.Findings, "CERT_INCOMPLETE_PRESENTED_CHAIN") {
			t.Errorf("must NOT emit CERT_INCOMPLETE_PRESENTED_CHAIN on valid cross-signed chain, findings=%+v", report.Findings)
		}
		if hasFinding(report.Findings, "CERT_MISSING_INTERMEDIATE") {
			t.Errorf("must NOT emit CERT_MISSING_INTERMEDIATE on valid cross-signed chain, findings=%+v", report.Findings)
		}
	})

	t.Run("expired leaf on complete cross-signed chain still not incomplete", func(t *testing.T) {
		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.leafCert.NotAfter.Add(24 * time.Hour),
			Presented:    []*x509.Certificate{pki.leafCert, pki.intermCert, crossSignedRoot},
			Candidates:   candidates,
			MozillaRoots: pool,
			SystemRoots:  pool,
		})

		if report.Trust.PresentedChainOnlyTrusted {
			t.Errorf("expected PresentedChainOnlyTrusted=false for expired leaf")
		}
		if hasFinding(report.Findings, "CERT_INCOMPLETE_PRESENTED_CHAIN") {
			t.Errorf("must NOT emit CERT_INCOMPLETE_PRESENTED_CHAIN when presented chain reaches a trusted anchor, findings=%+v", report.Findings)
		}
	})
}

func TestAnalyzeAIAFetchedRootProvenance(t *testing.T) {
	pki := newTestPKI(t)

	t.Run("AIA returning existing trusted root preserves trusted anchor provenance", func(t *testing.T) {
		// Intermediate with AIA pointing to a bundle that returns pki.rootCert
		// alongside a missing intermediate. Also test direct index deduplication.
		idx := newCandidateIndex()
		idx.add(pki.rootCert, certbundle.SourceMozillaRoots, true, false)

		// Attempt to add the same root cert from an untrusted AIA source.
		entry := idx.add(pki.rootCert, "aia:http://aia.example.com/root.crt", false, false)
		if !entry.trustedAnchor {
			t.Error("expected trustedAnchor to remain true when AIA returns an existing trusted root")
		}
		if entry.source != certbundle.SourceMozillaRoots {
			t.Errorf("expected source=%q to be preserved, got %q", certbundle.SourceMozillaRoots, entry.source)
		}

		// End-to-end: leaf has AIA returning both the missing intermediate and the
		// already-trusted root; the root in the reconstructed path must retain
		// mozilla-ccadb-roots provenance and TrustedAnchor=true.
		aiaLeaf := createCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(110),
			Subject:               pkix.Name{CommonName: "app.example.com"},
			DNSNames:              []string{"app.example.com"},
			NotBefore:             pki.now.Add(-24 * time.Hour),
			NotAfter:              pki.now.Add(90 * time.Hour * 24),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			AuthorityKeyId:        pki.intermCert.SubjectKeyId,
			IssuingCertificateURL: []string{"http://aia.example.com/bundle.crt"},
		}, pki.intermCert, &pki.leafKey.PublicKey, pki.intermKey)

		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.now,
			Presented:    []*x509.Certificate{aiaLeaf},
			Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
			MozillaRoots: pki.mozillaRoots,
			FetchAIA: func(_ context.Context, rawURL string) ([]*certbundle.BundleCert, error) {
				return []*certbundle.BundleCert{
					{Cert: pki.intermCert, Source: "aia:" + rawURL, TrustedAnchor: false},
					{Cert: pki.rootCert, Source: "aia:" + rawURL, TrustedAnchor: false},
				}, nil
			},
		})

		if len(report.ReconstructedPaths) != 1 || !report.ReconstructedPaths[0].Complete {
			t.Fatalf("expected 1 complete path, got %+v", report.ReconstructedPaths)
		}
		rootNode := report.ReconstructedPaths[0].Certificates[len(report.ReconstructedPaths[0].Certificates)-1]
		if !rootNode.TrustedAnchor {
			t.Error("expected root node TrustedAnchor=true to be preserved")
		}
		if rootNode.Source != certbundle.SourceMozillaRoots {
			t.Errorf("expected root node Source=%q, got %q", certbundle.SourceMozillaRoots, rootNode.Source)
		}
	})

	t.Run("AIA returning untrusted root never elevates TrustedAnchor", func(t *testing.T) {
		untrustedRootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("untrustedRoot key: %v", err)
		}
		untrustedRoot := createCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(120),
			Subject:               pkix.Name{CommonName: "Untrusted AIA Root CA"},
			NotBefore:             pki.now.Add(-365 * 24 * time.Hour),
			NotAfter:              pki.now.Add(10 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SubjectKeyId:          []byte{12, 12, 12, 12},
		}, nil, &untrustedRootKey.PublicKey, untrustedRootKey)

		aiaInterm := createCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(121),
			Subject:               pkix.Name{CommonName: "Untrusted AIA Intermediate"},
			NotBefore:             pki.now.Add(-180 * 24 * time.Hour),
			NotAfter:              pki.now.Add(5 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SubjectKeyId:          []byte{13, 13, 13, 13},
			AuthorityKeyId:        []byte{12, 12, 12, 12},
			IssuingCertificateURL: []string{"http://aia.example.com/untrusted-root.crt"},
		}, untrustedRoot, &pki.intermKey.PublicKey, untrustedRootKey)

		aiaLeaf := createCert(t, &x509.Certificate{
			SerialNumber:   big.NewInt(122),
			Subject:        pkix.Name{CommonName: "app.example.com"},
			DNSNames:       []string{"app.example.com"},
			NotBefore:      pki.now.Add(-24 * time.Hour),
			NotAfter:       pki.now.Add(90 * 24 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			AuthorityKeyId: aiaInterm.SubjectKeyId,
		}, aiaInterm, &pki.leafKey.PublicKey, pki.intermKey)

		report := Analyze(context.Background(), Input{
			Target:       pki.target,
			ObservedAt:   pki.now,
			Presented:    []*x509.Certificate{aiaLeaf, aiaInterm},
			Candidates:   []*certbundle.BundleCert{{Cert: pki.rootCert, Source: certbundle.SourceMozillaRoots, TrustedAnchor: true}},
			MozillaRoots: pki.mozillaRoots,
			FetchAIA: func(_ context.Context, rawURL string) ([]*certbundle.BundleCert, error) {
				return []*certbundle.BundleCert{
					{Cert: untrustedRoot, Source: "aia:" + rawURL, TrustedAnchor: true}, // even if caller passed true, Analyze must force false
				}, nil
			},
		})

		if len(report.ReconstructedPaths) != 1 || !report.ReconstructedPaths[0].Complete {
			t.Fatalf("expected 1 complete path, got %+v", report.ReconstructedPaths)
		}
		rootNode := report.ReconstructedPaths[0].Certificates[len(report.ReconstructedPaths[0].Certificates)-1]
		if rootNode.TrustedAnchor {
			t.Error("AIA-fetched root not in Mozilla roots must have TrustedAnchor=false")
		}
		if rootNode.Source != "aia:http://aia.example.com/untrusted-root.crt" {
			t.Errorf("unexpected root node source %q", rootNode.Source)
		}
	})
}
