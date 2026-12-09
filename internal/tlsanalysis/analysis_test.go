package tlsanalysis

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsprobe"
)

func findingByID(findings []model.Finding, id string) (model.Finding, bool) {
	for _, f := range findings {
		if f.ID == id {
			return f, true
		}
	}
	return model.Finding{}, false
}

func TestAnalyzeFindings(t *testing.T) {
	tgt, _ := target.Parse("example.com", 443)
	res := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: time.Now().UTC(),
		Negotiated: &tlsprobe.NegotiatedHandshake{
			Version:       "TLS 1.2",
			VersionID:     tls.VersionTLS12,
			CipherSuite:   "TLS_RSA_WITH_AES_128_CBC_SHA",
			CipherSuiteID: tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		},
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeUnsupported},
			{Version: "TLS 1.2", VersionID: tls.VersionTLS12, Status: model.ProbeSupported, Negotiated: true},
			{Version: "TLS 1.1", VersionID: tls.VersionTLS11, Status: model.ProbeSupported, Deprecated: true, Insecure: true},
			{Version: "TLS 1.0", VersionID: tls.VersionTLS10, Status: model.ProbeInconclusive, Deprecated: true, Insecure: true, Error: "timeout"},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeUnsupported},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{
				ID:             tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				Name:           "TLS_RSA_WITH_AES_128_CBC_SHA",
				TLSVersion:     "TLS 1.2",
				ForwardSecrecy: false,
				Weak:           true,
				Status:         model.ProbeSupported,
				Negotiated:     true,
			},
		},
	}

	report := Analyze(res)
	if report.ObservationType != "tls" {
		t.Errorf("expected observation_type=tls, got %q", report.ObservationType)
	}

	expectedIDs := []string{
		"TLS_DEPRECATED_PROTOCOL",
		"TLS_NO_TLS13",
		"TLS_WEAK_CIPHER_SUITE",
		"TLS_NO_FORWARD_SECRECY",
		"TLS_NO_PQ_KEX",
		"TLS_INCONCLUSIVE_PROBES",
	}
	for _, id := range expectedIDs {
		if _, ok := findingByID(report.Findings, id); !ok {
			t.Errorf("expected finding %s to be present", id)
		}
	}
	if inc, ok := findingByID(report.Findings, "TLS_INCONCLUSIVE_PROBES"); ok && inc.Status != model.FindingInconclusive {
		t.Errorf("expected TLS_INCONCLUSIVE_PROBES status inconclusive, got %s", inc.Status)
	}
}

func TestAnalyzePQSupported(t *testing.T) {
	tgt, _ := target.Parse("example.com", 443)
	res := &tlsprobe.Result{
		Target:     tgt,
		ObservedAt: time.Now().UTC(),
		Negotiated: &tlsprobe.NegotiatedHandshake{
			Version:       "TLS 1.3",
			VersionID:     tls.VersionTLS13,
			CipherSuite:   "TLS_AES_256_GCM_SHA384",
			CipherSuiteID: tls.TLS_AES_256_GCM_SHA384,
		},
		Versions: []tlsprobe.VersionProbe{
			{Version: "TLS 1.3", VersionID: tls.VersionTLS13, Status: model.ProbeSupported, Negotiated: true},
			{Version: "TLS 1.2", VersionID: tls.VersionTLS12, Status: model.ProbeSupported},
		},
		KeyExchangeGroups: []tlsprobe.GroupProbe{
			{ID: uint16(tls.X25519MLKEM768), Name: "X25519MLKEM768", Category: cryptoalg.CategoryHybridPQ, PostQuantum: true, Status: model.ProbeSupported, Negotiated: true},
			{ID: uint16(tls.MLKEM1024), Name: "ML-KEM-1024", Category: cryptoalg.CategoryPurePQ, PostQuantum: true, CNSA2Approved: true, Status: model.ProbeSupported},
			{ID: uint16(tls.X25519), Name: "X25519", Category: cryptoalg.CategoryClassical, Status: model.ProbeSupported},
		},
		CipherSuites: []tlsprobe.CipherProbe{
			{ID: tls.TLS_AES_256_GCM_SHA384, Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", AEAD: true, ForwardSecrecy: true, CNSA2Approved: true, Status: model.ProbeSupported, Negotiated: true},
		},
	}

	report := Analyze(res)
	if !report.Capabilities.PQKeyExchangeSupported {
		t.Error("expected PQKeyExchangeSupported to be true")
	}
	if report.Capabilities.HybridPQGroupCount != 1 || report.Capabilities.PurePQGroupCount != 1 {
		t.Errorf("unexpected PQ counts: hybrid=%d pure=%d", report.Capabilities.HybridPQGroupCount, report.Capabilities.PurePQGroupCount)
	}
	if _, ok := findingByID(report.Findings, "TLS_PQ_KEX_SUPPORTED"); !ok {
		t.Error("expected TLS_PQ_KEX_SUPPORTED finding")
	}
	if _, ok := findingByID(report.Findings, "TLS_NO_PQ_KEX"); ok {
		t.Error("did not expect TLS_NO_PQ_KEX finding")
	}
}
