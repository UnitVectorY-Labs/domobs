// Package tlsanalysis performs pure, offline security and post-quantum readiness
// analysis over TLS observations collected by internal/tlsprobe.
package tlsanalysis

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsprobe"
)

// CapabilitiesSummary aggregates supported TLS protocol versions, cipher suites,
// and classical/post-quantum key exchange groups.
type CapabilitiesSummary struct {
	SupportedVersions      []string `json:"supported_versions,omitempty"`
	SupportedVersionCount  int      `json:"supported_version_count"`
	TLS13Supported         bool     `json:"tls13_supported"`
	DeprecatedVersions     []string `json:"deprecated_versions,omitempty"`
	SupportedCiphers       []string `json:"supported_ciphers,omitempty"`
	SupportedCipherCount   int      `json:"supported_cipher_count"`
	WeakCiphers            []string `json:"weak_ciphers,omitempty"`
	ClassicalGroups        []string `json:"classical_groups,omitempty"`
	ClassicalGroupCount    int      `json:"classical_group_count"`
	HybridPQGroups         []string `json:"hybrid_pq_groups,omitempty"`
	HybridPQGroupCount     int      `json:"hybrid_pq_group_count"`
	PurePQGroups           []string `json:"pure_pq_groups,omitempty"`
	PurePQGroupCount       int      `json:"pure_pq_group_count"`
	PQKeyExchangeSupported bool     `json:"pq_key_exchange_supported"`
}

// Report is the structured analysis output for a TLS observation.
type Report struct {
	model.ObservationMeta
	Negotiated            *tlsprobe.NegotiatedHandshake `json:"negotiated,omitempty"`
	Capabilities          CapabilitiesSummary           `json:"capabilities"`
	Versions              []tlsprobe.VersionProbe       `json:"versions"`
	KeyExchangeGroups     []tlsprobe.GroupProbe         `json:"key_exchange_groups"`
	CipherSuites          []tlsprobe.CipherProbe        `json:"cipher_suites"`
	CertificateAlgorithms []tlsprobe.CertSigSummary     `json:"certificate_algorithms,omitempty"`
	Findings              []model.Finding               `json:"findings"`
	ConnectionCount       int                           `json:"connection_count"`
	Limitations           []string                      `json:"limitations,omitempty"`
	Errors                []string                      `json:"errors,omitempty"`
}

// Analyze evaluates a tlsprobe.Result without performing any network operations
// and returns a structured Report with capability summaries and findings.
func Analyze(res *tlsprobe.Result) *Report {
	report := &Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "tls",
		},
		Findings: make([]model.Finding, 0),
	}
	if res == nil {
		return report
	}

	report.ObservedAt = res.ObservedAt
	report.Target = res.Target
	report.Negotiated = res.Negotiated
	report.Versions = append([]tlsprobe.VersionProbe(nil), res.Versions...)
	report.KeyExchangeGroups = append([]tlsprobe.GroupProbe(nil), res.KeyExchangeGroups...)
	report.CipherSuites = append([]tlsprobe.CipherProbe(nil), res.CipherSuites...)
	report.CertificateAlgorithms = append([]tlsprobe.CertSigSummary(nil), res.CertificateAlgorithms...)
	report.ConnectionCount = res.ConnectionCount
	report.Limitations = append([]string(nil), res.Limitations...)
	report.Errors = append([]string(nil), res.Errors...)

	var (
		caps                 CapabilitiesSummary
		inconclusiveEvidence []string
		tls13Status          model.ProbeStatus
		weakCipherEvidence   []string
		hasInsecureCipher    bool
		noPFSEvidence        []string
		noPFSSeen            = make(map[string]bool)
		pqSupportedEvidence  []string
		pqInconclusiveCount  int
		pqTotalCount         int
	)

	// 1. Evaluate protocol versions.
	for _, v := range res.Versions {
		if v.VersionID == tls.VersionTLS13 {
			tls13Status = v.Status
		}
		switch v.Status {
		case model.ProbeSupported:
			caps.SupportedVersions = append(caps.SupportedVersions, v.Version)
			if v.VersionID == tls.VersionTLS13 {
				caps.TLS13Supported = true
			}
			if v.Deprecated {
				caps.DeprecatedVersions = append(caps.DeprecatedVersions, v.Version)
			}
		case model.ProbeInconclusive:
			inconclusiveEvidence = append(inconclusiveEvidence, formatInconclusive("version", v.Version, v.Error))
		}
	}
	caps.SupportedVersionCount = len(caps.SupportedVersions)

	// 2. Evaluate key exchange groups.
	for _, g := range res.KeyExchangeGroups {
		if g.PostQuantum {
			pqTotalCount++
		}
		switch g.Status {
		case model.ProbeSupported:
			switch g.Category {
			case cryptoalg.CategoryPurePQ:
				caps.PurePQGroups = append(caps.PurePQGroups, g.Name)
				caps.PQKeyExchangeSupported = true
				pqSupportedEvidence = append(pqSupportedEvidence, formatGroupEvidence(g))
			case cryptoalg.CategoryHybridPQ, cryptoalg.CategoryExperimentalPQ:
				caps.HybridPQGroups = append(caps.HybridPQGroups, g.Name)
				caps.PQKeyExchangeSupported = true
				pqSupportedEvidence = append(pqSupportedEvidence, formatGroupEvidence(g))
			case cryptoalg.CategoryClassical:
				caps.ClassicalGroups = append(caps.ClassicalGroups, g.Name)
			}
		case model.ProbeInconclusive:
			if g.PostQuantum {
				pqInconclusiveCount++
			}
			inconclusiveEvidence = append(inconclusiveEvidence, formatInconclusive("key_exchange_group", g.Name, g.Error))
		}
	}
	caps.ClassicalGroupCount = len(caps.ClassicalGroups)
	caps.HybridPQGroupCount = len(caps.HybridPQGroups)
	caps.PurePQGroupCount = len(caps.PurePQGroups)

	// 3. Evaluate cipher suites.
	for _, c := range res.CipherSuites {
		switch c.Status {
		case model.ProbeSupported:
			caps.SupportedCiphers = append(caps.SupportedCiphers, c.Name)
			if c.Weak || c.Insecure {
				caps.WeakCiphers = append(caps.WeakCiphers, c.Name)
				info := cryptoalg.ClassifyCipherSuite(c.ID)
				ev := fmt.Sprintf("%s (%s)", c.Name, c.TLSVersion)
				if info.Reason != "" {
					ev = fmt.Sprintf("%s: %s", ev, info.Reason)
				}
				if c.Negotiated {
					ev += " [negotiated]"
				}
				weakCipherEvidence = append(weakCipherEvidence, ev)
				if c.Insecure {
					hasInsecureCipher = true
				}
			}
			if !c.ForwardSecrecy {
				if !noPFSSeen[c.Name] {
					noPFSSeen[c.Name] = true
					ev := fmt.Sprintf("%s (%s)", c.Name, c.TLSVersion)
					if c.Negotiated {
						ev += " [negotiated]"
					}
					noPFSEvidence = append(noPFSEvidence, ev)
				}
			}
		case model.ProbeInconclusive:
			inconclusiveEvidence = append(inconclusiveEvidence, formatInconclusive("cipher_suite", c.Name, c.Error))
		}
	}
	caps.SupportedCipherCount = len(caps.SupportedCiphers)

	// Also check baseline negotiated cipher suite in case it was not duplicated in CipherSuites.
	if res.Negotiated != nil && res.Negotiated.CipherSuiteID != 0 {
		negInfo := cryptoalg.ClassifyCipherSuite(res.Negotiated.CipherSuiteID)
		if !negInfo.ForwardSecrecy && !noPFSSeen[negInfo.Name] {
			noPFSSeen[negInfo.Name] = true
			noPFSEvidence = append(noPFSEvidence, fmt.Sprintf("%s (%s) [negotiated]", negInfo.Name, res.Negotiated.Version))
		}
	}

	report.Capabilities = caps

	// 4. Generate findings with stable IDs.
	if len(caps.DeprecatedVersions) > 0 {
		report.Findings = append(report.Findings, model.Finding{
			ID:       "TLS_DEPRECATED_PROTOCOL",
			Severity: model.SeverityHigh,
			Status:   model.FindingConfirmed,
			Title:    "Deprecated TLS protocol version supported",
			Explanation: fmt.Sprintf(
				"The endpoint accepts deprecated TLS protocol version(s) (%s), which are formally deprecated by RFC 8996 due to known cryptographic weaknesses.",
				strings.Join(caps.DeprecatedVersions, ", "),
			),
			Evidence:    append([]string(nil), caps.DeprecatedVersions...),
			Remediation: "Disable TLS 1.0 and TLS 1.1 on the server and require TLS 1.2 or TLS 1.3.",
			Scope:       "tls",
		})
	}

	if tls13Status == model.ProbeUnsupported {
		report.Findings = append(report.Findings, model.Finding{
			ID:          "TLS_NO_TLS13",
			Severity:    model.SeverityMedium,
			Status:      model.FindingConfirmed,
			Title:       "TLS 1.3 is not supported",
			Explanation: "The endpoint rejected TLS 1.3. TLS 1.3 provides stronger default cryptography, removes legacy algorithms, reduces handshake latency, and is required for standardized post-quantum key exchange.",
			Evidence:    []string{"TLS 1.3 probe status: unsupported"},
			Remediation: "Enable TLS 1.3 support on the server or TLS termination proxy.",
			Scope:       "tls",
		})
	}

	if len(weakCipherEvidence) > 0 {
		sev := model.SeverityMedium
		if hasInsecureCipher {
			sev = model.SeverityHigh
		}
		report.Findings = append(report.Findings, model.Finding{
			ID:          "TLS_WEAK_CIPHER_SUITE",
			Severity:    sev,
			Status:      model.FindingConfirmed,
			Title:       "Weak or deprecated TLS cipher suite supported",
			Explanation: "The endpoint accepted one or more weak, deprecated, or insecure cipher suites (such as RC4, 3DES, CBC-mode, SHA-1 MAC, or static RSA suites).",
			Evidence:    weakCipherEvidence,
			Remediation: "Disable weak and legacy cipher suites and restrict TLS 1.2 to modern AEAD ECDHE cipher suites.",
			Scope:       "tls",
		})
	}

	if len(noPFSEvidence) > 0 {
		report.Findings = append(report.Findings, model.Finding{
			ID:          "TLS_NO_FORWARD_SECRECY",
			Severity:    model.SeverityHigh,
			Status:      model.FindingConfirmed,
			Title:       "Cipher suite without forward secrecy supported",
			Explanation: "The endpoint accepted a cipher suite without forward secrecy (such as static RSA key exchange). Compromise of the server's long-term private key could allow decryption of previously recorded traffic.",
			Evidence:    noPFSEvidence,
			Remediation: "Disable static RSA cipher suites and require ephemeral ECDHE key exchange (TLS 1.2) or TLS 1.3.",
			Scope:       "tls",
		})
	}

	if caps.PQKeyExchangeSupported {
		report.Findings = append(report.Findings, model.Finding{
			ID:          "TLS_PQ_KEX_SUPPORTED",
			Severity:    model.SeverityInfo,
			Status:      model.FindingConfirmed,
			Title:       "Post-quantum or hybrid post-quantum key exchange supported",
			Explanation: "The endpoint supports at least one post-quantum or hybrid post-quantum TLS 1.3 key exchange group, mitigating harvest-now-decrypt-later risks against TLS session confidentiality.",
			Evidence:    pqSupportedEvidence,
			Scope:       "tls",
		})
	} else if pqTotalCount > 0 && pqInconclusiveCount < pqTotalCount {
		var classicalEv []string
		if len(caps.ClassicalGroups) > 0 {
			classicalEv = append(classicalEv, "Supported classical groups: "+strings.Join(caps.ClassicalGroups, ", "))
		} else {
			classicalEv = append(classicalEv, "No post-quantum or hybrid post-quantum key exchange groups accepted")
		}
		report.Findings = append(report.Findings, model.Finding{
			ID:          "TLS_NO_PQ_KEX",
			Severity:    model.SeverityInfo,
			Status:      model.FindingConfirmed,
			Title:       "Only classical TLS key exchange observed",
			Explanation: "None of the probed post-quantum or hybrid post-quantum key exchange groups were accepted; only classical key exchange was observed.",
			Evidence:    classicalEv,
			Remediation: "Enable TLS 1.3 hybrid post-quantum key exchange (such as X25519MLKEM768) when supported by your TLS stack.",
			Scope:       "tls",
		})
	}

	if len(inconclusiveEvidence) > 0 {
		report.Findings = append(report.Findings, model.Finding{
			ID:          "TLS_INCONCLUSIVE_PROBES",
			Severity:    model.SeverityInfo,
			Status:      model.FindingInconclusive,
			Title:       "One or more TLS capability probes were inconclusive",
			Explanation: "Some active TLS capability probes failed due to timeouts, connection errors, or unexpected responses, so those capabilities could not be conclusively determined.",
			Evidence:    inconclusiveEvidence,
			Remediation: "Re-run the probe with a higher timeout or verify network stability and rate-limiting policies.",
			Scope:       "tls",
		})
	}

	return report
}

func formatGroupEvidence(g tlsprobe.GroupProbe) string {
	s := fmt.Sprintf("%s (%s)", g.Name, g.Category)
	if g.Negotiated {
		s += " [negotiated]"
	}
	if g.HelloRetryRequest {
		s += " [HRR]"
	}
	return s
}

func formatInconclusive(kind, name, errMsg string) string {
	if errMsg != "" {
		return fmt.Sprintf("%s %s: %s", kind, name, errMsg)
	}
	return fmt.Sprintf("%s %s: inconclusive", kind, name)
}
