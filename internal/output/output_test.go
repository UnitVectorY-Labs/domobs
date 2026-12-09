package output

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/certbundle"
	"github.com/UnitVectorY-Labs/domobs/internal/certutil"
	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/pqcanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsprobe"
)

func sampleTLSReport() *tlsanalysis.Report {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("example.com", 443)
	return &tlsanalysis.Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "tls",
			ObservedAt:      now,
			Target:          tgt,
		},
		Negotiated: &tlsprobe.NegotiatedHandshake{
			Version:                "TLS 1.3",
			VersionID:              tls.VersionTLS13,
			CipherSuite:            "TLS_AES_256_GCM_SHA384",
			CipherSuiteID:          tls.TLS_AES_256_GCM_SHA384,
			KeyExchange:            "X25519MLKEM768",
			KeyExchangeID:          uint16(tls.X25519MLKEM768),
			KeyExchangeCategory:    cryptoalg.CategoryHybridPQ,
			ALPN:                   "h2",
			PeerIP:                 "192.0.2.1",
			PeerCertCount:          2,
			LeafPublicKeyAlgorithm: "ECDSA (P-256)",
			LeafSignatureAlgorithm: "ECDSA-SHA256",
		},
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeSupported, Negotiated: true},
			{Version: "TLS 1.2", VersionID: tls.VersionTLS12, Status: model.ProbeSupported},
			{Version: "TLS 1.1", VersionID: tls.VersionTLS11, Status: model.ProbeUnsupported, Deprecated: true},
			{Version: "TLS 1.0", VersionID: tls.VersionTLS10, Status: model.ProbeUnsupported, Deprecated: true, Insecure: true},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeSupported, Negotiated: true},
			{ID: uint16(tls.MLKEM1024), Name: "MLKEM1024", Category: cryptoalg.CategoryPurePQ, PostQuantum: true, CNSA2Approved: true, Status: model.ProbeUnsupported},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{ID: tls.TLS_AES_256_GCM_SHA384, Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, CNSA2Approved: true, Status: model.ProbeSupported, Negotiated: true},
			{ID: tls.TLS_AES_128_GCM_SHA256, Name: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, Status: model.ProbeSupported},
			{ID: tls.TLS_RSA_WITH_AES_128_CBC_SHA, Name: "TLS_RSA_WITH_AES_128_CBC_SHA", TLSVersion: "TLS 1.2", Weak: true, Status: model.ProbeUnsupported},
		},
		Findings: []model.Finding{
			{
				ID:          "TLS_PQ_KEX_SUPPORTED",
				Severity:    model.SeverityInfo,
				Status:      model.FindingConfirmed,
				Title:       "Post-quantum key exchange supported",
				Explanation: "Endpoint supports hybrid PQ key exchange.",
				Evidence:    []string{"X25519MLKEM768"},
			},
		},
		ConnectionCount: 14,
		Limitations:     []string{"Go crypto/tls ConnectionState does not expose handshake signature"},
	}
}

func sampleCertReport() *certanalysis.Report {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("example.com", 443)
	pathLen := 0
	leaf := &certutil.CertRecord{
		Position:              0,
		Role:                  "leaf",
		Source:                "server-presented",
		Subject:               "CN=example.com",
		SubjectCN:             "example.com",
		Issuer:                "CN=Test Interm CA",
		IssuerCN:              "Test Interm CA",
		SerialNumber:          "01:02",
		SANs:                  []string{"DNS:example.com", "DNS:www.example.com"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(60 * 24 * time.Hour),
		ValidityStatus:        "valid",
		DaysUntilExpiry:       60,
		PublicKeyAlgorithm:    "ECDSA",
		PublicKeyParameters:   "P-256",
		PublicKeyBits:         256,
		PublicKeyCategory:     cryptoalg.CategoryClassical,
		SignatureAlgorithm:    "ECDSA-SHA256",
		SignatureCategory:     cryptoalg.CategoryClassical,
		SHA256Fingerprint:     "AA:BB",
		SHA256Hex:             "aabb",
		BasicConstraintsValid: true,
		IsCA:                  false,
		PathLenConstraint:     &pathLen,
		KeyUsage:              []string{"DigitalSignature"},
		ExtKeyUsage:           []string{"ServerAuth"},
		PEM:                   "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
	}
	interm := &certutil.CertRecord{
		Position:              1,
		Role:                  "intermediate",
		Source:                "server-presented",
		Subject:               "CN=Test Interm CA",
		SubjectCN:             "Test Interm CA",
		Issuer:                "CN=Test Root CA",
		IssuerCN:              "Test Root CA",
		NotBefore:             now.Add(-365 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		ValidityStatus:        "valid",
		DaysUntilExpiry:       365,
		PublicKeyAlgorithm:    "RSA",
		PublicKeyBits:         2048,
		PublicKeyCategory:     cryptoalg.CategoryClassical,
		SignatureAlgorithm:    "SHA256-RSA",
		SignatureCategory:     cryptoalg.CategoryClassical,
		SHA256Fingerprint:     "CC:DD",
		SHA256Hex:             "ccdd",
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	root := &certutil.CertRecord{
		Role:              "root",
		Source:            "mozilla-root",
		TrustedAnchor:     true,
		Subject:           "CN=Test Root CA",
		SubjectCN:         "Test Root CA",
		Issuer:            "CN=Test Root CA",
		IssuerCN:          "Test Root CA",
		SHA256Fingerprint: "EE:FF",
	}
	return &certanalysis.Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "cert",
			ObservedAt:      now,
			Target:          tgt,
		},
		PresentedChain: []*certutil.CertRecord{leaf, interm},
		ReconstructedPaths: []certanalysis.ReconstructedPath{
			{
				PathIndex:        0,
				Complete:         true,
				TrustedByMozilla: true,
				TrustedBySystem:  true,
				Certificates: []certanalysis.ChainNode{
					{CertRecord: leaf, InPresentedChain: true},
					{CertRecord: interm, InPresentedChain: true},
					{CertRecord: root, InPresentedChain: false},
				},
			},
		},
		Trust: certanalysis.TrustValidation{
			MozillaTrusted:            true,
			SystemTrusted:             true,
			PresentedChainOnlyTrusted: true,
			HostnameValid:             true,
		},
		Findings: []model.Finding{},
		BundleSources: []certbundle.SourceStatus{
			{Name: certbundle.SourceMozillaRoots, Cached: true, LoadedCount: 150, LastUpdated: now},
		},
		Limitations: []string{"Sample internal limitation"},
	}
}

func samplePQCReport() *pqcanalysis.Report {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tgt, _ := target.Parse("example.com", 443)
	return &pqcanalysis.Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "pqc",
			ObservedAt:      now,
			Target:          tgt,
		},
		KeyEstablishment: pqcanalysis.KeyEstablishmentAssessment{
			Status:             "hybrid_pq",
			NegotiatedGroup:    "X25519MLKEM768",
			NegotiatedCategory: cryptoalg.CategoryHybridPQ,
			SupportedHybridPQ:  []string{"X25519MLKEM768"},
			Summary:            "Hybrid PQ supported.",
		},
		Authentication: pqcanalysis.AuthenticationAssessment{
			HandshakeSignatureNote: "Go crypto/tls does not expose handshake signature",
			LeafPublicKey:          "ECDSA (P-256)",
			LeafPublicKeyCategory:  cryptoalg.CategoryClassical,
			LeafSignature:          "ECDSA-SHA256",
			LeafSignatureCategory:  cryptoalg.CategoryClassical,
			QuantumResistantAuth:   false,
			Summary:                "Classical leaf auth.",
		},
		CertificateChain: pqcanalysis.CertChainPQCAssessment{
			OverallStatus: "classical_only",
			Leaf: pqcanalysis.CertRolePQC{
				Subject:            "CN=example.com",
				Algorithm:          "ECDSA (P-256)",
				SignatureAlgorithm: "ECDSA-SHA256",
			},
			Summary: "Classical chain.",
		},
		CNSA2: pqcanalysis.CNSA2Assessment{
			PolicySource:     pqcanalysis.CNSA2PolicySource,
			PolicyVersion:    pqcanalysis.CNSA2PolicyVersion,
			PolicyDate:       pqcanalysis.CNSA2PolicyDate,
			ProfileReference: pqcanalysis.CNSA2ProfileReference,
			Disclaimer:       pqcanalysis.CNSA2Disclaimer,
			Assumptions:      []string{"Internal assumption"},
			Criteria: []pqcanalysis.CNSA2Criterion{
				{
					ID:          "cnsa2_tls_version",
					Name:        "TLS Protocol",
					Requirement: "TLS 1.3",
					Status:      model.CriterionMeets,
					Observed:    "TLS 1.3",
					Explanation: "TLS 1.3 supported.",
				},
				{
					ID:          "cnsa2_kex",
					Name:        "Key Exchange",
					Requirement: "ML-KEM-1024",
					Status:      model.CriterionPartiallyMeets,
					Observed:    "X25519MLKEM768 (hybrid)",
					Explanation: "Hybrid ML-KEM-768 observed.",
				},
				{
					ID:          "cnsa2_auth",
					Name:        "Server Auth",
					Requirement: "ML-DSA-87",
					Status:      model.CriterionDoesNotMeet,
					Observed:    "ECDSA (P-256)",
					Explanation: "Classical certificate.",
				},
			},
		},
		Findings:    []model.Finding{},
		Limitations: []string{"Internal limitation"},
	}
}

func TestShouldColorWriter(t *testing.T) {
	var buf bytes.Buffer
	if ShouldColorWriter(&buf) {
		t.Error("ShouldColorWriter(bytes.Buffer) = true, want false")
	}

	t.Setenv("NO_COLOR", "")
	if ShouldColorWriter(&buf) {
		t.Error("ShouldColorWriter with NO_COLOR set = true, want false")
	}
}

func TestTableAlignmentIgnoresANSI(t *testing.T) {
	plain := NewTable(Palette{Enabled: false}, "COL1", "COL2", "COL3")
	plain.AddRow("TLS 1.3", Palette{Enabled: false}.Status("supported"), "default")
	plain.AddRow("TLS 1.0", Palette{Enabled: false}.Status("unsupported"), "deprecated")

	colored := NewTable(Palette{Enabled: true}, "COL1", "COL2", "COL3")
	colored.AddRow("TLS 1.3", Palette{Enabled: true}.Status("supported"), Palette{Enabled: true}.Cyan("default"))
	colored.AddRow("TLS 1.0", Palette{Enabled: true}.Status("unsupported"), Palette{Enabled: true}.Dim("deprecated"))

	var plainBuf, colorBuf bytes.Buffer
	if err := plain.Render(&plainBuf); err != nil {
		t.Fatalf("plain.Render: %v", err)
	}
	if err := colored.Render(&colorBuf); err != nil {
		t.Fatalf("colored.Render: %v", err)
	}

	if !strings.Contains(colorBuf.String(), "\x1b[") {
		t.Error("expected ANSI escape codes in colored table")
	}
	if StripANSI(colorBuf.String()) != plainBuf.String() {
		t.Errorf("StripANSI(colored) != plain\n--- stripped ---\n%s\n--- plain ---\n%s", StripANSI(colorBuf.String()), plainBuf.String())
	}
}

func TestStreamlinedJSON(t *testing.T) {
	t.Run("WriteTLSJSON", func(t *testing.T) {
		var buf bytes.Buffer
		if err := WriteTLSJSON(&buf, sampleTLSReport()); err != nil {
			t.Fatalf("WriteTLSJSON error: %v", err)
		}
		var raw map[string]any
		if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
			t.Fatalf("json.Unmarshal: %v\n%s", err, buf.String())
		}
		if raw["type"] != "tls" {
			t.Errorf("type = %v, want tls", raw["type"])
		}
		for _, want := range []string{"type", "observed_at", "target", "negotiated", "protocols", "key_exchange", "cipher_suites", "findings"} {
			if _, ok := raw[want]; !ok {
				t.Errorf("missing key %q", want)
			}
		}
		for _, forbidden := range []string{"connection_count", "limitations", "observation_type"} {
			if _, ok := raw[forbidden]; ok {
				t.Errorf("unexpected leaked internal key %q in TLS JSON", forbidden)
			}
		}
		// Unsupported cipher suite must be omitted from cipher_suites.
		ciphers := raw["cipher_suites"].([]any)
		if len(ciphers) != 2 {
			t.Errorf("cipher_suites len = %d, want 2 (unsupported suites should be omitted)", len(ciphers))
		}
		// Finding should not leak status:"confirmed".
		findings := raw["findings"].([]any)
		f0 := findings[0].(map[string]any)
		if _, ok := f0["status"]; ok {
			t.Errorf("unexpected finding status field in streamlined JSON: %v", f0)
		}
	})

	t.Run("WriteCertJSON", func(t *testing.T) {
		var buf bytes.Buffer
		if err := WriteCertJSON(&buf, sampleCertReport()); err != nil {
			t.Fatalf("WriteCertJSON error: %v", err)
		}
		var raw map[string]any
		if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
			t.Fatalf("json.Unmarshal: %v\n%s", err, buf.String())
		}
		if raw["type"] != "cert" {
			t.Errorf("type = %v, want cert", raw["type"])
		}
		for _, want := range []string{"type", "observed_at", "target", "trust", "presented_chain", "reconstructed_paths", "findings"} {
			if _, ok := raw[want]; !ok {
				t.Errorf("missing key %q", want)
			}
		}
		for _, forbidden := range []string{"bundle_sources", "limitations", "observation_type"} {
			if _, ok := raw[forbidden]; ok {
				t.Errorf("unexpected leaked internal key %q in Cert JSON", forbidden)
			}
		}
		chain := raw["presented_chain"].([]any)
		leaf := chain[0].(map[string]any)
		if !strings.Contains(leaf["pem"].(string), "BEGIN CERTIFICATE") {
			t.Errorf("expected PEM preserved when present on CertRecord")
		}
	})

	t.Run("WritePQCJSON", func(t *testing.T) {
		var buf bytes.Buffer
		if err := WritePQCJSON(&buf, samplePQCReport()); err != nil {
			t.Fatalf("WritePQCJSON error: %v", err)
		}
		var raw map[string]any
		if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
			t.Fatalf("json.Unmarshal: %v\n%s", err, buf.String())
		}
		if raw["type"] != "pqc" {
			t.Errorf("type = %v, want pqc", raw["type"])
		}
		for _, want := range []string{"type", "observed_at", "target", "key_establishment", "authentication", "certificate_chain", "cnsa_2_0", "findings"} {
			if _, ok := raw[want]; !ok {
				t.Errorf("missing key %q", want)
			}
		}
		for _, forbidden := range []string{"limitations", "observation_type"} {
			if _, ok := raw[forbidden]; ok {
				t.Errorf("unexpected leaked internal key %q in PQC JSON", forbidden)
			}
		}
		auth := raw["authentication"].(map[string]any)
		if _, ok := auth["handshake_signature_note"]; ok {
			t.Errorf("unexpected handshake_signature_note in PQC JSON")
		}
		cnsa := raw["cnsa_2_0"].(map[string]any)
		if _, ok := cnsa["assumptions"]; ok {
			t.Errorf("unexpected assumptions in PQC JSON")
		}
	})
}

func TestHumanFormatters(t *testing.T) {
	t.Run("FormatTLS plain and colored match when stripped", func(t *testing.T) {
		var plainBuf, colorBuf bytes.Buffer
		if err := FormatTLS(&plainBuf, sampleTLSReport(), Options{Color: false}); err != nil {
			t.Fatalf("FormatTLS plain error: %v", err)
		}
		if err := FormatTLS(&colorBuf, sampleTLSReport(), Options{Color: true}); err != nil {
			t.Fatalf("FormatTLS color error: %v", err)
		}
		plain := plainBuf.String()
		colored := colorBuf.String()

		if strings.Contains(plain, "\x1b[") {
			t.Error("FormatTLS(Color=false) contains ANSI escape sequences")
		}
		if !strings.Contains(colored, "\x1b[") {
			t.Error("FormatTLS(Color=true) missing ANSI escape sequences")
		}
		if StripANSI(colored) != plain {
			t.Errorf("StripANSI(colored) != plain for FormatTLS")
		}
		for _, want := range []string{
			"domobs tls", "example.com:443", "192.0.2.1", "alpn: h2",
			"Negotiated", "Protocols", "Key Exchange", "Cipher Suites", "Findings",
			"X25519MLKEM768", "TLS_AES_256_GCM_SHA384", "[INFO]",
		} {
			if !strings.Contains(plain, want) {
				t.Errorf("FormatTLS missing %q\noutput:\n%s", want, plain)
			}
		}
		for _, forbidden := range []string{"Connections:", "Limitations", "ConnectionState", "TLS_RSA_WITH_AES_128_CBC_SHA"} {
			if strings.Contains(plain, forbidden) {
				t.Errorf("FormatTLS should not contain %q\noutput:\n%s", forbidden, plain)
			}
		}
	})

	t.Run("FormatCert without and with PEM", func(t *testing.T) {
		var plainBuf, colorBuf, pemBuf bytes.Buffer
		if err := FormatCert(&plainBuf, sampleCertReport(), Options{Color: false, ShowPEM: false}); err != nil {
			t.Fatalf("FormatCert plain error: %v", err)
		}
		if err := FormatCert(&colorBuf, sampleCertReport(), Options{Color: true, ShowPEM: false}); err != nil {
			t.Fatalf("FormatCert color error: %v", err)
		}
		if err := FormatCert(&pemBuf, sampleCertReport(), Options{Color: false, ShowPEM: true}); err != nil {
			t.Fatalf("FormatCert PEM error: %v", err)
		}

		plain := plainBuf.String()
		if strings.Contains(plain, "\x1b[") {
			t.Error("FormatCert(Color=false) contains ANSI escape sequences")
		}
		if StripANSI(colorBuf.String()) != plain {
			t.Error("StripANSI(colored) != plain for FormatCert")
		}
		if strings.Contains(plain, "BEGIN CERTIFICATE") {
			t.Error("FormatCert(ShowPEM=false) should not include PEM block")
		}
		if !strings.Contains(pemBuf.String(), "-----BEGIN CERTIFICATE-----") {
			t.Error("FormatCert(ShowPEM=true) expected PEM block")
		}
		for _, want := range []string{
			"domobs cert", "Trust", "Valid ✓", "Hostname ✓", "Mozilla ✓", "System ✓", "Presented Chain ✓",
			"Presented Chain", "Reconstructed Paths", "Path 1", "No certificate issues found.",
		} {
			if !strings.Contains(plain, want) {
				t.Errorf("FormatCert missing %q\noutput:\n%s", want, plain)
			}
		}
		for _, forbidden := range []string{"Bundle Sources", "Limitations"} {
			if strings.Contains(plain, forbidden) {
				t.Errorf("FormatCert should not contain %q when no bundle errors", forbidden)
			}
		}
	})

	t.Run("FormatCert shows warning only when bundle source fails", func(t *testing.T) {
		rep := sampleCertReport()
		rep.BundleSources = append(rep.BundleSources, certbundle.SourceStatus{
			Name:  certbundle.SourceCCADBIntermediates,
			Error: "offline cache miss",
		})
		var buf bytes.Buffer
		if err := FormatCert(&buf, rep, Options{}); err != nil {
			t.Fatalf("FormatCert error: %v", err)
		}
		if !strings.Contains(buf.String(), "Bundle source warning:") {
			t.Errorf("expected bundle source warning in output:\n%s", buf.String())
		}
	})

	t.Run("FormatPQC plain and colored match when stripped", func(t *testing.T) {
		var plainBuf, colorBuf bytes.Buffer
		if err := FormatPQC(&plainBuf, samplePQCReport(), Options{Color: false}); err != nil {
			t.Fatalf("FormatPQC plain error: %v", err)
		}
		if err := FormatPQC(&colorBuf, samplePQCReport(), Options{Color: true}); err != nil {
			t.Fatalf("FormatPQC color error: %v", err)
		}
		plain := plainBuf.String()
		if strings.Contains(plain, "\x1b[") {
			t.Error("FormatPQC(Color=false) contains ANSI escape sequences")
		}
		if StripANSI(colorBuf.String()) != plain {
			t.Error("StripANSI(colored) != plain for FormatPQC")
		}
		for _, want := range []string{
			"domobs pqc", "Post-Quantum Readiness", "Key Establishment", "Authentication", "Certificate Chain",
			"CNSA 2.0 Assessment", "✓ Meets", "~ Partial", "✗ Fail", "NSA CNSA 2.0 (FAQ v2.2)", "Findings",
		} {
			if !strings.Contains(plain, want) {
				t.Errorf("FormatPQC missing %q\noutput:\n%s", want, plain)
			}
		}
		for _, forbidden := range []string{"Limitations", "crypto/tls"} {
			if strings.Contains(plain, forbidden) {
				t.Errorf("FormatPQC should not contain %q\noutput:\n%s", forbidden, plain)
			}
		}
	})
}
