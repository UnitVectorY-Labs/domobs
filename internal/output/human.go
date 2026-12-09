package output

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/certutil"
	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/pqcanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsprobe"
)

type lineWriter struct {
	w   io.Writer
	err error
}

func (lw *lineWriter) printf(format string, args ...any) {
	if lw.err != nil {
		return
	}
	_, lw.err = fmt.Fprintf(lw.w, format, args...)
}

func (lw *lineWriter) println(args ...any) {
	if lw.err != nil {
		return
	}
	_, lw.err = fmt.Fprintln(lw.w, args...)
}

func formatTargetDisplay(t *target.Target) string {
	if t == nil {
		return "unknown"
	}
	if t.Host != "" && t.Host != t.ASCIIHost {
		return fmt.Sprintf("%s (%s)", t.Host, t.Address)
	}
	return t.Address
}

func formatTimeUTC(ts time.Time) string {
	if ts.IsZero() {
		return "unknown"
	}
	return ts.UTC().Format(time.RFC3339)
}

func probeStatusTag(status model.ProbeStatus) string {
	switch status {
	case model.ProbeSupported:
		return "SUPPORTED"
	case model.ProbeUnsupported:
		return "UNSUPPORTED"
	case model.ProbeInconclusive:
		return "INCONCLUSIVE"
	default:
		return strings.ToUpper(string(status))
	}
}

func criterionStatusTag(status model.CriterionStatus) string {
	switch status {
	case model.CriterionMeets:
		return "[MEETS]"
	case model.CriterionPartiallyMeets:
		return "[PARTIALLY MEETS]"
	case model.CriterionDoesNotMeet:
		return "[DOES NOT MEET]"
	case model.CriterionNotApplicable:
		return "[NOT APPLICABLE]"
	case model.CriterionUnableToDetermine:
		return "[UNABLE TO DETERMINE]"
	default:
		return "[" + strings.ToUpper(string(status)) + "]"
	}
}

func writeFindings(lw *lineWriter, findings []model.Finding, includeScope bool) {
	if len(findings) == 0 {
		lw.println("  None.")
		return
	}
	for _, f := range findings {
		scopeSuffix := ""
		if includeScope && f.Scope != "" {
			scopeSuffix = fmt.Sprintf(" [scope: %s]", f.Scope)
		}
		lw.printf("  [%s] [%s] %s: %s%s\n",
			strings.ToUpper(string(f.Severity)),
			strings.ToUpper(string(f.Status)),
			f.ID,
			f.Title,
			scopeSuffix,
		)
		if f.Explanation != "" {
			lw.printf("    %s\n", f.Explanation)
		}
		if len(f.Evidence) > 0 {
			lw.printf("    Evidence: %s\n", strings.Join(f.Evidence, "; "))
		}
		if f.Remediation != "" {
			lw.printf("    Remediation: %s\n", f.Remediation)
		}
	}
}

func writeList(lw *lineWriter, items []string) {
	for _, item := range items {
		lw.printf("  - %s\n", item)
	}
}

// FormatTLS writes a plain-text human-readable TLS observation report to w.
func FormatTLS(w io.Writer, r *tlsanalysis.Report) error {
	if r == nil {
		return nil
	}
	lw := &lineWriter{w: w}

	lw.println("TLS Observation Report")
	lw.println("======================")
	lw.printf("Target:      %s\n", formatTargetDisplay(r.Target))
	lw.printf("Observed At: %s\n", formatTimeUTC(r.ObservedAt))
	if r.Negotiated != nil && r.Negotiated.PeerIP != "" {
		lw.printf("Peer IP:     %s\n", r.Negotiated.PeerIP)
	}
	lw.printf("Connections: %d\n", r.ConnectionCount)

	// Negotiated Handshake
	lw.println()
	lw.println("Negotiated Handshake (Default)")
	lw.println("------------------------------")
	if r.Negotiated == nil {
		lw.println("  Unavailable.")
	} else {
		n := r.Negotiated
		lw.printf("  Protocol Version:    %s\n", n.Version)
		lw.printf("  Cipher Suite:        %s\n", n.CipherSuite)
		kexLine := fmt.Sprintf("%s (%s)", n.KeyExchange, n.KeyExchangeCategory)
		if n.HelloRetryRequest {
			kexLine += " [HelloRetryRequest]"
		}
		lw.printf("  Key Exchange Group:  %s\n", kexLine)
		if n.ALPN != "" {
			lw.printf("  ALPN Protocol:       %s\n", n.ALPN)
		}
		lw.printf("  Peer Certificates:   %d\n", n.PeerCertCount)
		if n.LeafPublicKeyAlgorithm != "" {
			lw.printf("  Leaf Public Key:     %s\n", n.LeafPublicKeyAlgorithm)
		}
		if n.LeafSignatureAlgorithm != "" {
			lw.printf("  Leaf Signature:      %s\n", n.LeafSignatureAlgorithm)
		}
	}

	// Probed Protocol Versions
	lw.println()
	lw.println("Probed Protocol Versions")
	lw.println("------------------------")
	if len(r.Versions) == 0 {
		lw.println("  None probed.")
	} else {
		for _, v := range r.Versions {
			var tags []string
			if v.Negotiated {
				tags = append(tags, "negotiated")
			}
			if v.Deprecated {
				tags = append(tags, "deprecated")
			}
			if v.Insecure {
				tags = append(tags, "insecure")
			}
			tagStr := ""
			if len(tags) > 0 {
				tagStr = " [" + strings.Join(tags, ", ") + "]"
			}
			lw.printf("  %-10s %-12s%s\n", v.Version, probeStatusTag(v.Status), tagStr)
		}
	}

	// Probed Key Exchange Groups
	lw.println()
	lw.println("Probed Key Exchange Groups")
	lw.println("--------------------------")
	if len(r.KeyExchangeGroups) == 0 {
		lw.println("  None probed.")
	} else {
		var pqGroups, classicalGroups []tlsprobe.GroupProbe
		for _, g := range r.KeyExchangeGroups {
			if g.PostQuantum || g.Category == cryptoalg.CategoryPurePQ || g.Category == cryptoalg.CategoryHybridPQ || g.Category == cryptoalg.CategoryExperimentalPQ {
				pqGroups = append(pqGroups, g)
			} else {
				classicalGroups = append(classicalGroups, g)
			}
		}

		if len(pqGroups) > 0 {
			lw.println("  Post-Quantum / Hybrid Groups:")
			for _, g := range pqGroups {
				writeGroupLine(lw, g)
			}
		}
		if len(classicalGroups) > 0 {
			lw.println("  Classical Groups:")
			for _, g := range classicalGroups {
				writeGroupLine(lw, g)
			}
		}
	}

	// Probed Cipher Suites
	lw.println()
	lw.println("Probed Cipher Suites")
	lw.println("--------------------")
	if len(r.CipherSuites) == 0 {
		lw.println("  None probed.")
	} else {
		for _, c := range r.CipherSuites {
			var tags []string
			if c.Negotiated {
				tags = append(tags, "negotiated")
			} else if c.Status == model.ProbeSupported {
				tags = append(tags, "probed")
			}
			if c.CNSA2Approved {
				tags = append(tags, "CNSA 2.0")
			}
			if c.Insecure {
				tags = append(tags, "insecure")
			} else if c.Weak {
				tags = append(tags, "weak")
			}
			if !c.ForwardSecrecy && c.Status == model.ProbeSupported {
				tags = append(tags, "no-pfs")
			}
			tagStr := ""
			if len(tags) > 0 {
				tagStr = " [" + strings.Join(tags, ", ") + "]"
			}
			lw.printf("  %-8s %-48s %-12s%s\n", c.TLSVersion, c.Name, probeStatusTag(c.Status), tagStr)
		}
	}

	// Certificate Cryptographic Summary
	lw.println()
	lw.println("Certificate Cryptographic Summary")
	lw.println("---------------------------------")
	if len(r.CertificateAlgorithms) == 0 {
		lw.println("  No certificates observed.")
	} else {
		for _, c := range r.CertificateAlgorithms {
			pub := c.PublicKeyAlgorithm
			if c.PublicKeyParameters != "" && c.PublicKeyParameters != c.PublicKeyAlgorithm {
				pub = fmt.Sprintf("%s (%s)", c.PublicKeyAlgorithm, c.PublicKeyParameters)
			}
			lw.printf("  [%d] %-12s %s\n", c.Position, c.Role, c.Subject)
			lw.printf("      Public Key: %s (%s) | Signature: %s (%s)\n",
				pub, c.PublicKeyCategory, c.SignatureAlgorithm, c.SignatureCategory)
		}
	}

	// Findings
	lw.println()
	lw.println("Findings")
	lw.println("--------")
	writeFindings(lw, r.Findings, false)

	// Limitations
	if len(r.Limitations) > 0 {
		lw.println()
		lw.println("Limitations")
		lw.println("-----------")
		writeList(lw, r.Limitations)
	}

	if len(r.Errors) > 0 {
		lw.println()
		lw.println("Errors")
		lw.println("------")
		writeList(lw, r.Errors)
	}

	return lw.err
}

func writeGroupLine(lw *lineWriter, g tlsprobe.GroupProbe) {
	var tags []string
	tags = append(tags, g.Category)
	if g.Negotiated {
		tags = append(tags, "negotiated")
	} else if g.Status == model.ProbeSupported {
		tags = append(tags, "probed")
	}
	if g.HelloRetryRequest {
		tags = append(tags, "HRR")
	}
	if g.CNSA2Approved {
		tags = append(tags, "CNSA 2.0")
	}
	lw.printf("    %-22s %-12s [%s]\n", g.Name, probeStatusTag(g.Status), strings.Join(tags, ", "))
}

// FormatCert writes a plain-text human-readable certificate chain report to w.
func FormatCert(w io.Writer, r *certanalysis.Report, showPEM bool) error {
	if r == nil {
		return nil
	}
	lw := &lineWriter{w: w}

	lw.println("Certificate Chain Observation Report")
	lw.println("====================================")
	lw.printf("Target:      %s\n", formatTargetDisplay(r.Target))
	lw.printf("Observed At: %s\n", formatTimeUTC(r.ObservedAt))

	// Trust & Hostname Validation
	lw.println()
	lw.println("Trust & Hostname Validation")
	lw.println("---------------------------")
	if r.Trust.HostnameValid {
		lw.println("  Hostname Match:                PASS")
	} else {
		lw.printf("  Hostname Match:                FAIL (%s)\n", r.Trust.HostnameError)
	}
	if r.Trust.PresentedChainOnlyTrusted {
		lw.println("  Presented Chain Only Trusted:  YES (validates without external intermediates)")
	} else {
		lw.println("  Presented Chain Only Trusted:  NO (does not validate using presented certificates alone)")
	}
	if r.Trust.MozillaTrusted {
		lw.println("  Mozilla Root Store Trust:      TRUSTED (with reconstructed chain)")
	} else {
		lw.printf("  Mozilla Root Store Trust:      UNTRUSTED (%s)\n", r.Trust.MozillaError)
	}
	if r.Trust.SystemTrusted {
		lw.println("  System Root Store Trust:       TRUSTED (with reconstructed chain)")
	} else {
		lw.printf("  System Root Store Trust:       UNTRUSTED (%s)\n", r.Trust.SystemError)
	}

	// Section 1: Presented Certificate Chain
	lw.println()
	lw.println("1. Presented Certificate Chain (Server Order)")
	lw.println("---------------------------------------------")
	if len(r.PresentedChain) == 0 {
		lw.println("  No certificates presented by the server.")
	} else {
		for _, rec := range r.PresentedChain {
			writeCertRecord(lw, rec, showPEM)
		}
	}

	// Section 2: Reconstructed Certificate Chains
	lw.println()
	lw.println("2. Reconstructed Certificate Chains")
	lw.println("-----------------------------------")
	if len(r.ReconstructedPaths) == 0 {
		lw.println("  No candidate chains could be reconstructed.")
	} else {
		for _, p := range r.ReconstructedPaths {
			status := "INCOMPLETE"
			if p.Complete {
				status = "COMPLETE"
			}
			var pathTags []string
			if p.TrustedByMozilla {
				pathTags = append(pathTags, "Mozilla: trusted")
			} else {
				pathTags = append(pathTags, "Mozilla: untrusted")
			}
			if p.TrustedBySystem {
				pathTags = append(pathTags, "System: trusted")
			} else {
				pathTags = append(pathTags, "System: untrusted")
			}
			if p.UsesExternalCerts {
				pathTags = append(pathTags, "uses external intermediates")
			}
			if p.HasCrossSigned {
				pathTags = append(pathTags, "contains cross-signed cert")
			}
			lw.printf("  Path %d: %s (%s)\n", p.PathIndex+1, status, strings.Join(pathTags, ", "))

			for i, node := range p.Certificates {
				if node.IsMissing {
					lw.printf("    [%d] [MISSING ISSUER] %s\n", i, node.MissingSubject)
					continue
				}
				rec := node.CertRecord
				if rec == nil {
					continue
				}
				originTag := "[external: " + rec.Source + "]"
				if node.InPresentedChain {
					originTag = "[presented]"
				}
				trustTag := "[untrusted candidate]"
				if rec.TrustedAnchor {
					trustTag = "[trusted anchor]"
				} else if rec.Role == "leaf" {
					trustTag = "[leaf]"
				}
				crossTag := ""
				if node.CrossSignedGroup > 0 {
					crossTag = fmt.Sprintf(" [cross-signed #%d]", node.CrossSignedGroup)
				}
				lw.printf("    [%d] %-12s %s %s %s%s\n", i, rec.Role, rec.Subject, originTag, trustTag, crossTag)
				lw.printf("        Issuer: %s | Expires: %s (%s) | SHA-256: %s\n",
					rec.Issuer,
					formatTimeUTC(rec.NotAfter),
					rec.ValidityStatus,
					rec.SHA256Fingerprint,
				)
			}
			if !p.Complete && p.MissingIssuer != "" {
				lw.printf("    Missing Issuer: %s\n", p.MissingIssuer)
			}
		}
	}

	// Section 3: Certificate Findings
	lw.println()
	lw.println("3. Certificate Findings")
	lw.println("-----------------------")
	writeFindings(lw, r.Findings, true)

	// Bundle Sources
	if len(r.BundleSources) > 0 {
		lw.println()
		lw.println("Bundle Sources")
		lw.println("--------------")
		for _, src := range r.BundleSources {
			if src.Error != "" {
				lw.printf("  - %s: ERROR (%s)\n", src.Name, src.Error)
				continue
			}
			origin := "downloaded"
			if src.Cached {
				origin = "cached"
			}
			lw.printf("  - %s: %d certificates (%s, updated %s)\n",
				src.Name, src.LoadedCount, origin, formatTimeUTC(src.LastUpdated))
		}
	}

	// Limitations
	if len(r.Limitations) > 0 {
		lw.println()
		lw.println("Limitations")
		lw.println("-----------")
		writeList(lw, r.Limitations)
	}

	if len(r.Errors) > 0 {
		lw.println()
		lw.println("Errors")
		lw.println("------")
		writeList(lw, r.Errors)
	}

	return lw.err
}

func writeCertRecord(lw *lineWriter, rec *certutil.CertRecord, showPEM bool) {
	if rec == nil {
		return
	}
	anchor := ""
	if rec.TrustedAnchor {
		anchor = " [trusted anchor]"
	}
	lw.printf("  [%d] Role: %s%s\n", rec.Position, rec.Role, anchor)
	lw.printf("      Subject:           %s\n", rec.Subject)
	lw.printf("      Issuer:            %s\n", rec.Issuer)
	if rec.SerialNumber != "" {
		lw.printf("      Serial Number:     %s\n", rec.SerialNumber)
	}
	if len(rec.SANs) > 0 {
		lw.printf("      SANs:              %s\n", strings.Join(rec.SANs, ", "))
	}
	lw.printf("      Validity:          %s to %s (%s, %d days remaining)\n",
		formatTimeUTC(rec.NotBefore),
		formatTimeUTC(rec.NotAfter),
		rec.ValidityStatus,
		rec.DaysUntilExpiry,
	)
	pub := rec.PublicKeyAlgorithm
	if rec.PublicKeyParameters != "" && rec.PublicKeyParameters != rec.PublicKeyAlgorithm {
		pub = fmt.Sprintf("%s (%s)", rec.PublicKeyAlgorithm, rec.PublicKeyParameters)
	}
	lw.printf("      Public Key:        %s [%s]\n", pub, rec.PublicKeyCategory)
	lw.printf("      Signature Alg:     %s [%s]\n", rec.SignatureAlgorithm, rec.SignatureCategory)
	lw.printf("      SHA-256:           %s\n", rec.SHA256Fingerprint)
	if rec.SKI != "" {
		lw.printf("      SKI:               %s\n", rec.SKI)
	}
	if rec.AKI != "" {
		lw.printf("      AKI:               %s\n", rec.AKI)
	}
	if rec.BasicConstraintsValid {
		bc := fmt.Sprintf("CA:%t", rec.IsCA)
		if rec.PathLenConstraint != nil {
			bc += fmt.Sprintf(", pathlen:%d", *rec.PathLenConstraint)
		}
		lw.printf("      Basic Constraints: %s\n", bc)
	}
	if len(rec.KeyUsage) > 0 {
		lw.printf("      Key Usage:         %s\n", strings.Join(rec.KeyUsage, ", "))
	}
	if len(rec.ExtKeyUsage) > 0 {
		lw.printf("      Ext Key Usage:     %s\n", strings.Join(rec.ExtKeyUsage, ", "))
	}
	if showPEM && rec.PEM != "" {
		lw.println("      PEM:")
		for _, line := range strings.Split(strings.TrimRight(rec.PEM, "\n"), "\n") {
			lw.printf("        %s\n", line)
		}
	}
}

// FormatPQC writes a plain-text human-readable post-quantum & CNSA 2.0 report to w.
func FormatPQC(w io.Writer, r *pqcanalysis.Report) error {
	if r == nil {
		return nil
	}
	lw := &lineWriter{w: w}

	lw.println("Post-Quantum Cryptography & CNSA 2.0 Readiness Report")
	lw.println("=====================================================")
	lw.printf("Target:      %s\n", formatTargetDisplay(r.Target))
	lw.printf("Observed At: %s\n", formatTimeUTC(r.ObservedAt))

	// TLS Key Establishment Assessment
	lw.println()
	lw.println("TLS Key Establishment Assessment")
	lw.println("--------------------------------")
	lw.printf("  Status:              %s\n", r.KeyEstablishment.Status)
	if r.KeyEstablishment.NegotiatedGroup != "" {
		lw.printf("  Negotiated Group:    %s (%s)\n", r.KeyEstablishment.NegotiatedGroup, r.KeyEstablishment.NegotiatedCategory)
	}
	if len(r.KeyEstablishment.SupportedPurePQ) > 0 {
		lw.printf("  Pure PQ Groups:      %s\n", strings.Join(r.KeyEstablishment.SupportedPurePQ, ", "))
	}
	if len(r.KeyEstablishment.SupportedHybridPQ) > 0 {
		lw.printf("  Hybrid PQ Groups:    %s\n", strings.Join(r.KeyEstablishment.SupportedHybridPQ, ", "))
	}
	if len(r.KeyEstablishment.SupportedExperimentalPQ) > 0 {
		lw.printf("  Experimental Groups: %s\n", strings.Join(r.KeyEstablishment.SupportedExperimentalPQ, ", "))
	}
	if len(r.KeyEstablishment.SupportedClassical) > 0 {
		lw.printf("  Classical Groups:    %s\n", strings.Join(r.KeyEstablishment.SupportedClassical, ", "))
	}
	lw.printf("  Summary:             %s\n", r.KeyEstablishment.Summary)

	// TLS Authentication & Signature Assessment
	lw.println()
	lw.println("TLS Authentication & Signature Assessment")
	lw.println("-----------------------------------------")
	lw.printf("  Quantum-Resistant Auth: %t\n", r.Authentication.QuantumResistantAuth)
	if r.Authentication.LeafPublicKey != "" {
		lw.printf("  Leaf Public Key:        %s (%s)\n", r.Authentication.LeafPublicKey, r.Authentication.LeafPublicKeyCategory)
	}
	if r.Authentication.LeafSignature != "" {
		lw.printf("  Leaf Signature:         %s (%s)\n", r.Authentication.LeafSignature, r.Authentication.LeafSignatureCategory)
	}
	lw.printf("  Summary:                %s\n", r.Authentication.Summary)
	if r.Authentication.HandshakeSignatureNote != "" {
		lw.printf("  Note:                   %s\n", r.Authentication.HandshakeSignatureNote)
	}

	// Certificate Chain PQC Assessment
	lw.println()
	lw.println("Certificate Chain PQC Assessment")
	lw.println("--------------------------------")
	lw.printf("  Overall Status: %s\n", r.CertificateChain.OverallStatus)
	lw.printf("  Summary:        %s\n", r.CertificateChain.Summary)
	if r.CertificateChain.Leaf.Algorithm != "" {
		lw.printf("  Leaf:           key=%s, sig=%s, pq=%t, cnsa2=%t",
			r.CertificateChain.Leaf.Algorithm,
			r.CertificateChain.Leaf.SignatureAlgorithm,
			r.CertificateChain.Leaf.PostQuantum,
			r.CertificateChain.Leaf.CNSA2Approved,
		)
		if r.CertificateChain.Leaf.Subject != "" {
			lw.printf(" (%s)", r.CertificateChain.Leaf.Subject)
		}
		lw.println()
	}
	if len(r.CertificateChain.Intermediates) > 0 {
		lw.println("  Intermediates:")
		for _, im := range r.CertificateChain.Intermediates {
			writeCertRolePQCLine(lw, im)
		}
	}
	if len(r.CertificateChain.Roots) > 0 {
		lw.println("  Roots:")
		for _, rt := range r.CertificateChain.Roots {
			writeCertRolePQCLine(lw, rt)
		}
	}

	// CNSA 2.0 Observable Technical Assessment
	lw.println()
	lw.println("CNSA 2.0 Observable Technical Assessment")
	lw.println("----------------------------------------")
	lw.printf("  Policy Source:     %s (%s, %s)\n", r.CNSA2.PolicySource, r.CNSA2.PolicyVersion, r.CNSA2.PolicyDate)
	lw.printf("  Profile Reference: %s\n", r.CNSA2.ProfileReference)
	lw.printf("  Disclaimer:        %s\n", r.CNSA2.Disclaimer)
	lw.println()
	for _, c := range r.CNSA2.Criteria {
		lw.printf("  %-21s %s (%s)\n", criterionStatusTag(c.Status), c.Name, c.ID)
		lw.printf("    Requirement: %s\n", c.Requirement)
		lw.printf("    Observed:    %s\n", c.Observed)
		lw.printf("    Explanation: %s\n", c.Explanation)
	}

	// Findings
	lw.println()
	lw.println("Findings")
	lw.println("--------")
	writeFindings(lw, r.Findings, false)

	// Limitations
	if len(r.Limitations) > 0 {
		lw.println()
		lw.println("Limitations")
		lw.println("-----------")
		writeList(lw, r.Limitations)
	}

	if len(r.Errors) > 0 {
		lw.println()
		lw.println("Errors")
		lw.println("------")
		writeList(lw, r.Errors)
	}

	return lw.err
}

func writeCertRolePQCLine(lw *lineWriter, role pqcanalysis.CertRolePQC) {
	line := fmt.Sprintf("    - key=%s, sig=%s, pq=%t, cnsa2=%t",
		role.Algorithm, role.SignatureAlgorithm, role.PostQuantum, role.CNSA2Approved)
	if role.Source != "" {
		line += fmt.Sprintf(" [%s]", role.Source)
	}
	if role.Subject != "" {
		line += fmt.Sprintf(" (%s)", role.Subject)
	}
	lw.println(line)
}
