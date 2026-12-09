package cryptoalg

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestClassifyGroup(t *testing.T) {
	tests := []struct {
		name           string
		id             tls.CurveID
		wantName       string
		wantCategory   string
		wantPQ         bool
		wantCNSA2      bool
		wantDeprecated bool
		wantNISTLevel  int
	}{
		{
			name:          "ML-KEM-1024 pure PQ CNSA 2.0",
			id:            tls.MLKEM1024,
			wantName:      "ML-KEM-1024",
			wantCategory:  CategoryPurePQ,
			wantPQ:        true,
			wantCNSA2:     true,
			wantNISTLevel: 5,
		},
		{
			name:          "X25519MLKEM768 hybrid PQ",
			id:            tls.X25519MLKEM768,
			wantName:      "X25519MLKEM768",
			wantCategory:  CategoryHybridPQ,
			wantPQ:        true,
			wantNISTLevel: 3,
		},
		{
			name:          "SecP256r1MLKEM768 hybrid PQ",
			id:            tls.SecP256r1MLKEM768,
			wantName:      "SecP256r1MLKEM768",
			wantCategory:  CategoryHybridPQ,
			wantPQ:        true,
			wantNISTLevel: 3,
		},
		{
			name:          "SecP384r1MLKEM1024 hybrid PQ",
			id:            tls.SecP384r1MLKEM1024,
			wantName:      "SecP384r1MLKEM1024",
			wantCategory:  CategoryHybridPQ,
			wantPQ:        true,
			wantNISTLevel: 5,
		},
		{
			name:          "ML-KEM-512 pure PQ",
			id:            CurveMLKEM512,
			wantName:      "ML-KEM-512",
			wantCategory:  CategoryPurePQ,
			wantPQ:        true,
			wantNISTLevel: 1,
		},
		{
			name:          "ML-KEM-768 pure PQ",
			id:            CurveMLKEM768,
			wantName:      "ML-KEM-768",
			wantCategory:  CategoryPurePQ,
			wantPQ:        true,
			wantNISTLevel: 3,
		},
		{
			name:           "X25519Kyber768Draft00 experimental deprecated",
			id:             CurveX25519Kyber768Draft00,
			wantName:       "X25519Kyber768Draft00",
			wantCategory:   CategoryExperimentalPQ,
			wantPQ:         true,
			wantDeprecated: true,
			wantNISTLevel:  3,
		},
		{
			name:         "X25519 classical",
			id:           tls.X25519,
			wantName:     "X25519",
			wantCategory: CategoryClassical,
		},
		{
			name:         "X448 classical",
			id:           CurveX448,
			wantName:     "X448",
			wantCategory: CategoryClassical,
		},
		{
			name:         "P-256 classical",
			id:           tls.CurveP256,
			wantName:     "P-256",
			wantCategory: CategoryClassical,
		},
		{
			name:         "P-384 classical",
			id:           tls.CurveP384,
			wantName:     "P-384",
			wantCategory: CategoryClassical,
		},
		{
			name:         "P-521 classical",
			id:           tls.CurveP521,
			wantName:     "P-521",
			wantCategory: CategoryClassical,
		},
		{
			name:           "0 legacy static RSA",
			id:             0,
			wantName:       "None (RSA/Static)",
			wantCategory:   CategoryLegacy,
			wantDeprecated: true,
		},
		{
			name:         "unknown group",
			id:           tls.CurveID(0x9999),
			wantName:     "Unknown (0x9999)",
			wantCategory: CategoryUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyGroup(tc.id)
			if got.ID != uint16(tc.id) {
				t.Errorf("ID = 0x%04x, want 0x%04x", got.ID, uint16(tc.id))
			}
			if got.Name != tc.wantName {
				t.Errorf("Name = %q, want %q", got.Name, tc.wantName)
			}
			if got.Category != tc.wantCategory {
				t.Errorf("Category = %q, want %q", got.Category, tc.wantCategory)
			}
			if got.PostQuantum != tc.wantPQ {
				t.Errorf("PostQuantum = %v, want %v", got.PostQuantum, tc.wantPQ)
			}
			if got.CNSA2Approved != tc.wantCNSA2 {
				t.Errorf("CNSA2Approved = %v, want %v", got.CNSA2Approved, tc.wantCNSA2)
			}
			if got.Deprecated != tc.wantDeprecated {
				t.Errorf("Deprecated = %v, want %v", got.Deprecated, tc.wantDeprecated)
			}
			if got.NISTLevel != tc.wantNISTLevel {
				t.Errorf("NISTLevel = %d, want %d", got.NISTLevel, tc.wantNISTLevel)
			}
		})
	}
}

func TestClassifyVersion(t *testing.T) {
	tests := []struct {
		name           string
		version        uint16
		wantName       string
		wantDeprecated bool
		wantInsecure   bool
		wantCNSA2      bool
	}{
		{name: "TLS 1.3", version: tls.VersionTLS13, wantName: "TLS 1.3", wantCNSA2: true},
		{name: "TLS 1.2", version: tls.VersionTLS12, wantName: "TLS 1.2"},
		{name: "TLS 1.1", version: tls.VersionTLS11, wantName: "TLS 1.1", wantDeprecated: true, wantInsecure: true},
		{name: "TLS 1.0", version: tls.VersionTLS10, wantName: "TLS 1.0", wantDeprecated: true, wantInsecure: true},
		{name: "SSL 3.0", version: 0x0300, wantName: "SSL 3.0", wantDeprecated: true, wantInsecure: true},
		{name: "Unknown", version: 0x0200, wantName: "Unknown (0x0200)"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyVersion(tc.version)
			if got.ID != tc.version {
				t.Errorf("ID = 0x%04x, want 0x%04x", got.ID, tc.version)
			}
			if got.Name != tc.wantName {
				t.Errorf("Name = %q, want %q", got.Name, tc.wantName)
			}
			if got.Deprecated != tc.wantDeprecated {
				t.Errorf("Deprecated = %v, want %v", got.Deprecated, tc.wantDeprecated)
			}
			if got.Insecure != tc.wantInsecure {
				t.Errorf("Insecure = %v, want %v", got.Insecure, tc.wantInsecure)
			}
			if got.CNSA2Approved != tc.wantCNSA2 {
				t.Errorf("CNSA2Approved = %v, want %v", got.CNSA2Approved, tc.wantCNSA2)
			}
		})
	}
}

func TestClassifyCipherSuite(t *testing.T) {
	tests := []struct {
		name         string
		id           uint16
		wantTLS13    bool
		wantAEAD     bool
		wantPFS      bool
		wantWeak     bool
		wantInsecure bool
		wantCNSA2    bool
	}{
		{
			name:      "TLS_AES_256_GCM_SHA384 CNSA 2.0",
			id:        tls.TLS_AES_256_GCM_SHA384,
			wantTLS13: true,
			wantAEAD:  true,
			wantPFS:   true,
			wantCNSA2: true,
		},
		{
			name:      "TLS_AES_128_GCM_SHA256",
			id:        tls.TLS_AES_128_GCM_SHA256,
			wantTLS13: true,
			wantAEAD:  true,
			wantPFS:   true,
		},
		{
			name:      "TLS_CHACHA20_POLY1305_SHA256",
			id:        tls.TLS_CHACHA20_POLY1305_SHA256,
			wantTLS13: true,
			wantAEAD:  true,
			wantPFS:   true,
		},
		{
			name:     "modern TLS 1.2 ECDHE AES-GCM",
			id:       tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			wantAEAD: true,
			wantPFS:  true,
		},
		{
			name:     "modern TLS 1.2 ECDHE ChaCha20",
			id:       tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			wantAEAD: true,
			wantPFS:  true,
		},
		{
			name:     "weak TLS 1.2 CBC with SHA-1",
			id:       tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			wantPFS:  true,
			wantWeak: true,
		},
		{
			name:     "weak static RSA GCM (no PFS)",
			id:       tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			wantAEAD: true,
			wantWeak: true,
		},
		{
			name:         "insecure 3DES",
			id:           tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			wantWeak:     true,
			wantInsecure: true,
		},
		{
			name:         "insecure RC4",
			id:           tls.TLS_RSA_WITH_RC4_128_SHA,
			wantWeak:     true,
			wantInsecure: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyCipherSuite(tc.id)
			if got.ID != tc.id {
				t.Errorf("ID = 0x%04x, want 0x%04x", got.ID, tc.id)
			}
			if got.TLS13 != tc.wantTLS13 {
				t.Errorf("TLS13 = %v, want %v", got.TLS13, tc.wantTLS13)
			}
			if got.AEAD != tc.wantAEAD {
				t.Errorf("AEAD = %v, want %v", got.AEAD, tc.wantAEAD)
			}
			if got.ForwardSecrecy != tc.wantPFS {
				t.Errorf("ForwardSecrecy = %v, want %v", got.ForwardSecrecy, tc.wantPFS)
			}
			if got.Weak != tc.wantWeak {
				t.Errorf("Weak = %v, want %v", got.Weak, tc.wantWeak)
			}
			if got.Insecure != tc.wantInsecure {
				t.Errorf("Insecure = %v, want %v", got.Insecure, tc.wantInsecure)
			}
			if got.CNSA2Approved != tc.wantCNSA2 {
				t.Errorf("CNSA2Approved = %v, want %v", got.CNSA2Approved, tc.wantCNSA2)
			}
			if tc.wantWeak && got.Reason == "" {
				t.Errorf("expected non-empty Reason for weak suite %s", got.Name)
			}
		})
	}
}

func makeSelfSignedCert(t *testing.T, pub, priv any, sigAlg x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "test.example"},
		NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestClassifyPublicKeyAndSignatureAlgorithm(t *testing.T) {
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa 2048: %v", err)
	}
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa 1024: %v", err)
	}
	ecP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa P-256: %v", err)
	}
	ecP384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa P-384: %v", err)
	}
	ecP224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa P-224: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa44: %v", err)
	}
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa65: %v", err)
	}
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa87: %v", err)
	}

	tests := []struct {
		name          string
		cert          *x509.Certificate
		wantPubAlg    string
		wantPubParams string
		wantPubCat    string
		wantPubPQ     bool
		wantPubWeak   bool
		wantPubCNSA2  bool
		wantSigName   string
		wantSigCat    string
		wantSigPQ     bool
		wantSigWeak   bool
		wantSigCNSA2  bool
	}{
		{
			name:        "nil certificate",
			cert:        nil,
			wantPubAlg:  "Unknown",
			wantPubCat:  CategoryUnknown,
			wantSigName: "Unknown",
			wantSigCat:  CategoryUnknown,
		},
		{
			name:          "RSA 2048 SHA256-RSA",
			cert:          makeSelfSignedCert(t, &rsa2048.PublicKey, rsa2048, x509.SHA256WithRSA),
			wantPubAlg:    "RSA",
			wantPubParams: "2048-bit",
			wantPubCat:    CategoryClassical,
			wantSigName:   "SHA256-RSA",
			wantSigCat:    CategoryClassical,
		},
		{
			name:          "weak RSA 1024",
			cert:          makeSelfSignedCert(t, &rsa1024.PublicKey, rsa1024, x509.SHA256WithRSA),
			wantPubAlg:    "RSA",
			wantPubParams: "1024-bit",
			wantPubCat:    CategoryClassical,
			wantPubWeak:   true,
			wantSigName:   "SHA256-RSA",
			wantSigCat:    CategoryClassical,
		},
		{
			name:          "ECDSA P-256",
			cert:          makeSelfSignedCert(t, &ecP256.PublicKey, ecP256, x509.ECDSAWithSHA256),
			wantPubAlg:    "ECDSA",
			wantPubParams: "P-256",
			wantPubCat:    CategoryClassical,
			wantSigName:   "ECDSA-SHA256",
			wantSigCat:    CategoryClassical,
		},
		{
			name:          "ECDSA P-384",
			cert:          makeSelfSignedCert(t, &ecP384.PublicKey, ecP384, x509.ECDSAWithSHA384),
			wantPubAlg:    "ECDSA",
			wantPubParams: "P-384",
			wantPubCat:    CategoryClassical,
			wantSigName:   "ECDSA-SHA384",
			wantSigCat:    CategoryClassical,
		},
		{
			name:          "weak ECDSA P-224",
			cert:          makeSelfSignedCert(t, &ecP224.PublicKey, ecP224, x509.ECDSAWithSHA256),
			wantPubAlg:    "ECDSA",
			wantPubParams: "P-224",
			wantPubCat:    CategoryClassical,
			wantPubWeak:   true,
			wantSigName:   "ECDSA-SHA256",
			wantSigCat:    CategoryClassical,
		},
		{
			name:          "Ed25519",
			cert:          makeSelfSignedCert(t, edPub, edPriv, x509.PureEd25519),
			wantPubAlg:    "Ed25519",
			wantPubParams: "Ed25519",
			wantPubCat:    CategoryClassical,
			wantSigName:   "Ed25519",
			wantSigCat:    CategoryClassical,
		},
		{
			name:          "ML-DSA-44",
			cert:          makeSelfSignedCert(t, mldsa44.Public(), mldsa44, x509.MLDSA44),
			wantPubAlg:    "ML-DSA",
			wantPubParams: "ML-DSA-44",
			wantPubCat:    CategoryPurePQ,
			wantPubPQ:     true,
			wantSigName:   "ML-DSA-44",
			wantSigCat:    CategoryPurePQ,
			wantSigPQ:     true,
		},
		{
			name:          "ML-DSA-65",
			cert:          makeSelfSignedCert(t, mldsa65.Public(), mldsa65, x509.MLDSA65),
			wantPubAlg:    "ML-DSA",
			wantPubParams: "ML-DSA-65",
			wantPubCat:    CategoryPurePQ,
			wantPubPQ:     true,
			wantSigName:   "ML-DSA-65",
			wantSigCat:    CategoryPurePQ,
			wantSigPQ:     true,
		},
		{
			name:          "ML-DSA-87 CNSA 2.0",
			cert:          makeSelfSignedCert(t, mldsa87.Public(), mldsa87, x509.MLDSA87),
			wantPubAlg:    "ML-DSA",
			wantPubParams: "ML-DSA-87",
			wantPubCat:    CategoryPurePQ,
			wantPubPQ:     true,
			wantPubCNSA2:  true,
			wantSigName:   "ML-DSA-87",
			wantSigCat:    CategoryPurePQ,
			wantSigPQ:     true,
			wantSigCNSA2:  true,
		},
		{
			name:          "weak SHA1WithRSA signature",
			cert:          &x509.Certificate{PublicKey: &rsa2048.PublicKey, SignatureAlgorithm: x509.SHA1WithRSA},
			wantPubAlg:    "RSA",
			wantPubParams: "2048-bit",
			wantPubCat:    CategoryClassical,
			wantSigName:   "SHA1-RSA",
			wantSigCat:    CategoryClassical,
			wantSigWeak:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pub := ClassifyPublicKey(tc.cert)
			if pub.Algorithm != tc.wantPubAlg {
				t.Errorf("PubKey.Algorithm = %q, want %q", pub.Algorithm, tc.wantPubAlg)
			}
			if pub.Parameters != tc.wantPubParams {
				t.Errorf("PubKey.Parameters = %q, want %q", pub.Parameters, tc.wantPubParams)
			}
			if pub.Category != tc.wantPubCat {
				t.Errorf("PubKey.Category = %q, want %q", pub.Category, tc.wantPubCat)
			}
			if pub.PostQuantum != tc.wantPubPQ {
				t.Errorf("PubKey.PostQuantum = %v, want %v", pub.PostQuantum, tc.wantPubPQ)
			}
			if pub.Weak != tc.wantPubWeak {
				t.Errorf("PubKey.Weak = %v, want %v", pub.Weak, tc.wantPubWeak)
			}
			if pub.CNSA2Approved != tc.wantPubCNSA2 {
				t.Errorf("PubKey.CNSA2Approved = %v, want %v", pub.CNSA2Approved, tc.wantPubCNSA2)
			}
			if tc.wantPubWeak && pub.WeakReason == "" {
				t.Errorf("expected non-empty WeakReason for weak public key")
			}

			sig := ClassifySignatureAlgorithm(tc.cert)
			if sig.Name != tc.wantSigName {
				t.Errorf("SigAlg.Name = %q, want %q", sig.Name, tc.wantSigName)
			}
			if sig.Category != tc.wantSigCat {
				t.Errorf("SigAlg.Category = %q, want %q", sig.Category, tc.wantSigCat)
			}
			if sig.PostQuantum != tc.wantSigPQ {
				t.Errorf("SigAlg.PostQuantum = %v, want %v", sig.PostQuantum, tc.wantSigPQ)
			}
			if sig.Weak != tc.wantSigWeak {
				t.Errorf("SigAlg.Weak = %v, want %v", sig.Weak, tc.wantSigWeak)
			}
			if sig.CNSA2Approved != tc.wantSigCNSA2 {
				t.Errorf("SigAlg.CNSA2Approved = %v, want %v", sig.CNSA2Approved, tc.wantSigCNSA2)
			}
		})
	}
}
