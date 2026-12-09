package pqcanalysis

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/certutil"
	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsprobe"
)

func criterionByID(criteria []CNSA2Criterion, id string) (CNSA2Criterion, bool) {
	for _, c := range criteria {
		if c.ID == id {
			return c, true
		}
	}
	return CNSA2Criterion{}, false
}

func findingByID(findings []model.Finding, id string) (model.Finding, bool) {
	for _, f := range findings {
		if f.ID == id {
			return f, true
		}
	}
	return model.Finding{}, false
}

func makeMLDSA87Chain(t *testing.T, now time.Time) (*certutil.CertRecord, *certutil.CertRecord) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa87 ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PQ Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.MLDSA87,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create PQ root: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse PQ root: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa87 leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "pq.example.com"},
		DNSNames:           []string{"pq.example.com"},
		NotBefore:          now.Add(-24 * time.Hour),
		NotAfter:           now.Add(90 * 24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA87,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create PQ leaf: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse PQ leaf: %v", err)
	}

	leafRec := certutil.Extract(leafCert, now, false)
	leafRec.Source = "server-presented"
	caRec := certutil.Extract(caCert, now, false)
	caRec.Source = "mozilla-ccadb-roots"
	return leafRec, caRec
}

func TestAnalyzePurePQCNSA2Meets(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("pq.example.com", 443)
	leafRec, caRec := makeMLDSA87Chain(t, now)

	tlsRes := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: now,
		Negotiated: &tlsprobe.NegotiatedHandshake{
			Version:             "TLS 1.3",
			VersionID:           tls.VersionTLS13,
			CipherSuite:         "TLS_AES_256_GCM_SHA384",
			CipherSuiteID:       tls.TLS_AES_256_GCM_SHA384,
			KeyExchange:         "ML-KEM-1024",
			KeyExchangeID:       uint16(tls.MLKEM1024),
			KeyExchangeCategory: cryptoalg.CategoryPurePQ,
		},
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeSupported, Negotiated: true},
			{Version: "TLS 1.2", VersionID: tls.VersionTLS12, Status: model.ProbeUnsupported},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.MLKEM1024), Name: "ML-KEM-1024", Category: cryptoalg.CategoryPurePQ, PostQuantum: true, CNSA2Approved: true, Status: model.ProbeSupported, Negotiated: true},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeUnsupported},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{ID: tls.TLS_AES_256_GCM_SHA384, Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, CNSA2Approved: true, Status: model.ProbeSupported, Negotiated: true},
			{ID: tls.TLS_AES_128_GCM_SHA256, Name: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, Status: model.ProbeUnsupported},
		},
	}

	certRep := &certanalysis.Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "cert",
			ObservedAt:      now,
			Target:          tgt,
		},
		PresentedChain: []*certutil.CertRecord{leafRec},
		ReconstructedPaths: []certanalysis.ReconstructedPath{
			{
				Complete: true,
				Certificates: []certanalysis.ChainNode{
					{CertRecord: leafRec, InPresentedChain: true},
					{CertRecord: caRec, InPresentedChain: false},
				},
			},
		},
	}

	report := Analyze(tlsRes, certRep)
	if report.ObservationType != "pqc" {
		t.Errorf("ObservationType = %q, want pqc", report.ObservationType)
	}
	if report.KeyEstablishment.Status != "pure_pq" {
		t.Errorf("KeyEstablishment.Status = %q, want pure_pq", report.KeyEstablishment.Status)
	}
	if !report.Authentication.QuantumResistantAuth {
		t.Error("expected QuantumResistantAuth=true")
	}
	if report.CertificateChain.OverallStatus != "pure_pq" {
		t.Errorf("CertificateChain.OverallStatus = %q, want pure_pq", report.CertificateChain.OverallStatus)
	}

	for _, id := range []string{
		"cnsa2_tls_version",
		"cnsa2_symmetric_cipher",
		"cnsa2_key_exchange",
		"cnsa2_leaf_signature",
		"cnsa2_chain_signatures",
	} {
		crit, ok := criterionByID(report.CNSA2.Criteria, id)
		if !ok {
			t.Fatalf("missing criterion %s", id)
		}
		if crit.Status != model.CriterionMeets {
			t.Errorf("criterion %s status = %s, want %s (observed=%q)", id, crit.Status, model.CriterionMeets, crit.Observed)
		}
	}
	if _, ok := findingByID(report.Findings, "PQC_CNSA2_GAP"); ok {
		t.Errorf("did not expect PQC_CNSA2_GAP for fully CNSA 2.0 compliant endpoint")
	}
}

func TestAnalyzeHybridPQWithClassicalCerts(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("hybrid.example.com", 443)

	tlsRes := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: now,
		Negotiated: &tlsprobe.NegotiatedHandshake{
			Version:             "TLS 1.3",
			VersionID:           tls.VersionTLS13,
			CipherSuite:         "TLS_AES_128_GCM_SHA256",
			CipherSuiteID:       tls.TLS_AES_128_GCM_SHA256,
			KeyExchange:         "X25519MLKEM768",
			KeyExchangeID:       uint16(tls.X25519MLKEM768),
			KeyExchangeCategory: cryptoalg.CategoryHybridPQ,
		},
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeSupported, Negotiated: true},
			{Version: "TLS 1.2", VersionID: tls.VersionTLS12, Status: model.ProbeSupported},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeSupported, Negotiated: true},
			{ID: uint16(tls.MLKEM1024), Name: "ML-KEM-1024", Category: cryptoalg.CategoryPurePQ, PostQuantum: true, CNSA2Approved: true, Status: model.ProbeUnsupported},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{ID: tls.TLS_AES_256_GCM_SHA384, Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, CNSA2Approved: true, Status: model.ProbeSupported},
			{ID: tls.TLS_AES_128_GCM_SHA256, Name: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, Status: model.ProbeSupported, Negotiated: true},
		},
		CertificateAlgorithms: []tlsprobe.CertSigSummary{
			{
				Position:            0,
				Role:                "leaf",
				Subject:             "CN=hybrid.example.com",
				PublicKeyAlgorithm:  "ECDSA",
				PublicKeyParameters: "P-256",
				PublicKeyCategory:   cryptoalg.CategoryClassical,
				SignatureAlgorithm:  "ECDSA-SHA256",
				SignatureCategory:   cryptoalg.CategoryClassical,
			},
		},
	}

	report := Analyze(tlsRes, nil)
	if report.KeyEstablishment.Status != "hybrid_pq" {
		t.Errorf("KeyEstablishment.Status = %q, want hybrid_pq", report.KeyEstablishment.Status)
	}
	if _, ok := findingByID(report.Findings, "PQC_HYBRID_KEX_ONLY"); !ok {
		t.Errorf("expected PQC_HYBRID_KEX_ONLY finding, got %+v", report.Findings)
	}
	if c, ok := criterionByID(report.CNSA2.Criteria, "cnsa2_key_exchange"); !ok || c.Status != model.CriterionDoesNotMeet {
		t.Errorf("cnsa2_key_exchange = %+v, want does_not_meet", c)
	}
	if c, ok := criterionByID(report.CNSA2.Criteria, "cnsa2_tls_version"); !ok || c.Status != model.CriterionPartiallyMeets {
		t.Errorf("cnsa2_tls_version = %+v, want partially_meets", c)
	}
}

func TestAnalyzeClassicalOnlyEndpoint(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("classical.example.com", 443)

	tlsRes := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: now,
		Negotiated: &tlsprobe.NegotiatedHandshake{
			Version:             "TLS 1.2",
			VersionID:           tls.VersionTLS12,
			KeyExchange:         "X25519",
			KeyExchangeID:       uint16(tls.X25519),
			KeyExchangeCategory: cryptoalg.CategoryClassical,
		},
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeUnsupported},
			{Version: "TLS 1.2", VersionID: tls.VersionTLS12, Status: model.ProbeSupported, Negotiated: true},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeUnsupported},
			{ID: uint16(tls.MLKEM1024), Name: "ML-KEM-1024", Category: cryptoalg.CategoryPurePQ, PostQuantum: true, CNSA2Approved: true, Status: model.ProbeUnsupported},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported, Negotiated: true},
		},
		CertificateAlgorithms: []tlsprobe.CertSigSummary{
			{
				Position:            0,
				Role:                "leaf",
				Subject:             "CN=classical.example.com",
				PublicKeyAlgorithm:  "RSA",
				PublicKeyParameters: "2048-bit",
				PublicKeyCategory:   cryptoalg.CategoryClassical,
				SignatureAlgorithm:  "SHA256-RSA",
				SignatureCategory:   cryptoalg.CategoryClassical,
			},
		},
	}

	report := Analyze(tlsRes, nil)
	if report.KeyEstablishment.Status != "classical_only" {
		t.Errorf("KeyEstablishment.Status = %q, want classical_only", report.KeyEstablishment.Status)
	}
	if _, ok := findingByID(report.Findings, "PQC_NO_PQ_KEX"); !ok {
		t.Error("expected PQC_NO_PQ_KEX finding")
	}
	if _, ok := findingByID(report.Findings, "PQC_CLASSICAL_CERT_CHAIN"); !ok {
		t.Error("expected PQC_CLASSICAL_CERT_CHAIN finding")
	}
	if _, ok := findingByID(report.Findings, "PQC_CNSA2_GAP"); !ok {
		t.Error("expected PQC_CNSA2_GAP finding")
	}
}

func TestAnalyzeInconclusiveProbes(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("flaky.example.com", 443)

	tlsRes := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: now,
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeInconclusive, Error: "i/o timeout"},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeInconclusive, Error: "i/o timeout"},
			{ID: uint16(tls.MLKEM1024), Name: "ML-KEM-1024", Category: cryptoalg.CategoryPurePQ, PostQuantum: true, CNSA2Approved: true, Status: model.ProbeInconclusive, Error: "i/o timeout"},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{ID: tls.TLS_AES_256_GCM_SHA384, Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", Status: model.ProbeInconclusive, Error: "i/o timeout"},
		},
	}

	report := Analyze(tlsRes, nil)
	if report.KeyEstablishment.Status != "inconclusive" {
		t.Errorf("KeyEstablishment.Status = %q, want inconclusive", report.KeyEstablishment.Status)
	}
	for _, crit := range report.CNSA2.Criteria {
		if crit.Status != model.CriterionUnableToDetermine {
			t.Errorf("criterion %s status = %s, want unable_to_determine", crit.ID, crit.Status)
		}
	}
	inc, ok := findingByID(report.Findings, "PQC_INCONCLUSIVE_PROBES")
	if !ok {
		t.Fatal("expected PQC_INCONCLUSIVE_PROBES finding")
	}
	if inc.Status != model.FindingInconclusive {
		t.Errorf("PQC_INCONCLUSIVE_PROBES status = %s, want inconclusive", inc.Status)
	}
}

func TestAnalyzeDeduplicatesCertificateVerifyLimitation(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("example.com", 443)

	tlsRes := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: now,
		Limitations: []string{
			"SSLv2 and SSLv3 are not probed by Go crypto/tls.",
			tlsprobe.HandshakeSignatureLimitation,
		},
	}

	report := Analyze(tlsRes, nil)
	count := 0
	for _, lim := range report.Limitations {
		if strings.Contains(lim, "CertificateVerify") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 CertificateVerify limitation, got %d in %q", count, report.Limitations)
	}
}

func TestCNSA2CriteriaConciseLabels(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("concise.example.com", 443)

	tlsRes := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: now,
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeSupported},
			{Version: "TLS 1.2", VersionID: tls.VersionTLS12, Status: model.ProbeSupported},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{ID: tls.TLS_AES_128_GCM_SHA256, Name: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS 1.3", Status: model.ProbeSupported},
			{ID: tls.TLS_AES_256_GCM_SHA384, Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", Status: model.ProbeSupported},
			{ID: tls.TLS_CHACHA20_POLY1305_SHA256, Name: "TLS_CHACHA20_POLY1305_SHA256", TLSVersion: "TLS 1.3", Status: model.ProbeSupported},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeSupported},
			{ID: uint16(tls.MLKEM1024), Name: "ML-KEM-1024", Category: cryptoalg.CategoryPurePQ, PostQuantum: true, CNSA2Approved: true, Status: model.ProbeUnsupported},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
			{ID: uint16(tls.CurveP256), Name: "P-256", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
			{ID: uint16(tls.CurveP384), Name: "P-384", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
			{ID: uint16(tls.CurveP521), Name: "P-521", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
		},
		CertificateAlgorithms: []tlsprobe.CertSigSummary{
			{Position: 0, Role: "leaf", PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: "P-256", SignatureAlgorithm: "ECDSA-SHA256"},
			{Position: 1, Role: "intermediate", PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: "P-256", SignatureAlgorithm: "ECDSA-SHA384"},
			{Position: 2, Role: "root", PublicKeyAlgorithm: "ECDSA", PublicKeyParameters: "P-384", SignatureAlgorithm: "SHA256-RSA"},
		},
	}

	report := Analyze(tlsRes, nil)
	want := map[string][2]string{
		"cnsa2_tls_version":      {"Protocol", "TLS 1.3"},
		"cnsa2_symmetric_cipher": {"Symmetric Cipher", "TLS_AES_256_GCM_SHA384"},
		"cnsa2_key_exchange":     {"Key Exchange", "ML-KEM-1024"},
		"cnsa2_leaf_signature":   {"Leaf Certificate", "ML-DSA-87"},
		"cnsa2_chain_signatures": {"CA Chain", "ML-DSA-87"},
	}
	for _, c := range report.CNSA2.Criteria {
		exp, ok := want[c.ID]
		if !ok {
			t.Errorf("unexpected criterion ID %q", c.ID)
			continue
		}
		if c.Name != exp[0] || c.Requirement != exp[1] {
			t.Errorf("criterion %s = (%q, %q), want (%q, %q)", c.ID, c.Name, c.Requirement, exp[0], exp[1])
		}
		if len(c.Requirement) > 44 {
			t.Errorf("criterion %s requirement too long (%d): %q", c.ID, len(c.Requirement), c.Requirement)
		}
		if len(c.Observed) > 48 {
			t.Errorf("criterion %s observed too long (%d): %q", c.ID, len(c.Observed), c.Observed)
		}
	}
}
