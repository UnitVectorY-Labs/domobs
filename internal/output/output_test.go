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
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeSupported, Negotiated: true},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{ID: tls.TLS_AES_256_GCM_SHA384, Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, CNSA2Approved: true, Status: model.ProbeSupported, Negotiated: true},
		},
		CertificateAlgorithms: []tlsprobe.CertSigSummary{
			{
				Position:            0,
				Role:                "leaf",
				Subject:             "CN=example.com",
				PublicKeyAlgorithm:  "ECDSA",
				PublicKeyParameters: "P-256",
				PublicKeyCategory:   cryptoalg.CategoryClassical,
				SignatureAlgorithm:  "ECDSA-SHA256",
				SignatureCategory:   cryptoalg.CategoryClassical,
			},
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
		ConnectionCount: 5,
		Limitations:     []string{"Sample limitation"},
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
		SerialNumber:          "01:02",
		SANs:                  []string{"DNS:example.com"},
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
	return &certanalysis.Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "cert",
			ObservedAt:      now,
			Target:          tgt,
		},
		PresentedChain: []*certutil.CertRecord{leaf},
		ReconstructedPaths: []certanalysis.ReconstructedPath{
			{
				PathIndex:        0,
				Complete:         true,
				TrustedByMozilla: true,
				TrustedBySystem:  true,
				Certificates: []certanalysis.ChainNode{
					{CertRecord: leaf, InPresentedChain: true},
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
		Limitations: []string{},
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
			Status:            "hybrid_pq",
			NegotiatedGroup:   "X25519MLKEM768",
			SupportedHybridPQ: []string{"X25519MLKEM768"},
			Summary:           "Hybrid PQ supported.",
		},
		Authentication: pqcanalysis.AuthenticationAssessment{
			LeafPublicKey:         "ECDSA (P-256)",
			LeafPublicKeyCategory: cryptoalg.CategoryClassical,
			LeafSignature:         "ECDSA-SHA256",
			LeafSignatureCategory: cryptoalg.CategoryClassical,
			QuantumResistantAuth:  false,
			Summary:               "Classical leaf auth.",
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
			Criteria: []pqcanalysis.CNSA2Criterion{
				{
					ID:          "cnsa2_tls_version",
					Name:        "TLS Protocol Version",
					Requirement: "TLS 1.3",
					Status:      model.CriterionMeets,
					Observed:    "TLS 1.3",
					Explanation: "TLS 1.3 only.",
				},
			},
		},
		Findings: []model.Finding{},
	}
}

func TestWriteJSONRoundTrip(t *testing.T) {
	tests := []struct {
		name         string
		report       any
		wantObsType  string
		requiredKeys []string
	}{
		{
			name:         "tls report JSON",
			report:       sampleTLSReport(),
			wantObsType:  "tls",
			requiredKeys: []string{"observation_type", "observed_at", "target", "negotiated", "capabilities", "versions", "key_exchange_groups", "cipher_suites", "findings"},
		},
		{
			name:         "cert report JSON",
			report:       sampleCertReport(),
			wantObsType:  "cert",
			requiredKeys: []string{"observation_type", "observed_at", "target", "presented_chain", "reconstructed_paths", "trust", "findings"},
		},
		{
			name:         "pqc report JSON",
			report:       samplePQCReport(),
			wantObsType:  "pqc",
			requiredKeys: []string{"observation_type", "observed_at", "target", "key_establishment", "authentication", "certificate_chain", "cnsa2", "findings"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteJSON(&buf, tc.report); err != nil {
				t.Fatalf("WriteJSON error: %v", err)
			}
			var raw map[string]any
			if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
				t.Fatalf("json.Unmarshal failed: %v\noutput:\n%s", err, buf.String())
			}
			if raw["observation_type"] != tc.wantObsType {
				t.Errorf("observation_type = %v, want %q", raw["observation_type"], tc.wantObsType)
			}
			for _, k := range tc.requiredKeys {
				if _, ok := raw[k]; !ok {
					t.Errorf("missing required JSON key %q", k)
				}
			}
		})
	}
}

func TestHumanFormattersNoANSI(t *testing.T) {
	t.Run("FormatTLS", func(t *testing.T) {
		var buf bytes.Buffer
		if err := FormatTLS(&buf, sampleTLSReport()); err != nil {
			t.Fatalf("FormatTLS error: %v", err)
		}
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Error("FormatTLS output contains ANSI escape sequences")
		}
		for _, want := range []string{"TLS Observation Report", "example.com:443", "X25519MLKEM768", "TLS_AES_256_GCM_SHA384", "TLS_PQ_KEX_SUPPORTED"} {
			if !strings.Contains(out, want) {
				t.Errorf("FormatTLS missing %q", want)
			}
		}
	})

	t.Run("FormatCert without PEM", func(t *testing.T) {
		var buf bytes.Buffer
		if err := FormatCert(&buf, sampleCertReport(), false); err != nil {
			t.Fatalf("FormatCert error: %v", err)
		}
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Error("FormatCert output contains ANSI escape sequences")
		}
		if strings.Contains(out, "BEGIN CERTIFICATE") {
			t.Error("FormatCert(showPEM=false) should not include PEM block")
		}
		for _, want := range []string{"Certificate Chain Observation Report", "1. Presented Certificate Chain", "2. Reconstructed Certificate Chains", "3. Certificate Findings"} {
			if !strings.Contains(out, want) {
				t.Errorf("FormatCert missing %q", want)
			}
		}
	})

	t.Run("FormatCert with PEM", func(t *testing.T) {
		var buf bytes.Buffer
		if err := FormatCert(&buf, sampleCertReport(), true); err != nil {
			t.Fatalf("FormatCert(showPEM=true) error: %v", err)
		}
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Error("FormatCert output contains ANSI escape sequences")
		}
		if !strings.Contains(out, "-----BEGIN CERTIFICATE-----") {
			t.Error("FormatCert(showPEM=true) expected PEM block in output")
		}
	})

	t.Run("FormatPQC", func(t *testing.T) {
		var buf bytes.Buffer
		if err := FormatPQC(&buf, samplePQCReport()); err != nil {
			t.Fatalf("FormatPQC error: %v", err)
		}
		out := buf.String()
		if strings.Contains(out, "\x1b[") {
			t.Error("FormatPQC output contains ANSI escape sequences")
		}
		for _, want := range []string{"Post-Quantum Cryptography & CNSA 2.0 Readiness Report", "X25519MLKEM768", "[MEETS]", "cnsa2_tls_version"} {
			if !strings.Contains(out, want) {
				t.Errorf("FormatPQC missing %q", want)
			}
		}
	})
}
