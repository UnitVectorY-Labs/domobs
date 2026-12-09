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

// Options controls human-readable formatting behavior.
type Options struct {
	Color   bool
	ShowPEM bool
}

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

func (lw *lineWriter) table(t *Table) {
	if lw.err != nil {
		return
	}
	lw.err = t.Render(lw.w)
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

func formatDateUTC(ts time.Time) string {
	if ts.IsZero() {
		return "unknown"
	}
	return ts.UTC().Format("2006-01-02")
}

func formatClassLabel(category string) string {
	switch category {
	case cryptoalg.CategoryPurePQ:
		return "Pure PQ"
	case cryptoalg.CategoryHybridPQ:
		return "Hybrid PQ"
	case cryptoalg.CategoryExperimentalPQ:
		return "Experimental PQ"
	case cryptoalg.CategoryClassical:
		return "Classical"
	case cryptoalg.CategoryLegacy:
		return "Legacy"
	default:
		if category == "" {
			return "Unknown"
		}
		return category
	}
}

func styleClassLabel(p Palette, category string) string {
	label := formatClassLabel(category)
	switch category {
	case cryptoalg.CategoryPurePQ:
		return p.Green(label)
	case cryptoalg.CategoryHybridPQ:
		return p.Cyan(label)
	case cryptoalg.CategoryExperimentalPQ:
		return p.Yellow(label)
	case cryptoalg.CategoryLegacy:
		return p.Red(label)
	default:
		return p.Dim(label)
	}
}

func isPQCategory(category string) bool {
	return category == cryptoalg.CategoryPurePQ ||
		category == cryptoalg.CategoryHybridPQ ||
		category == cryptoalg.CategoryExperimentalPQ
}

func writeHeader(lw *lineWriter, p Palette, cmd string, t *target.Target, meta ...string) {
	var parts []string
	parts = append(parts, p.Cyan("domobs "+cmd), p.Bold(formatTargetDisplay(t)))
	var filtered []string
	for _, m := range meta {
		if strings.TrimSpace(m) != "" {
			filtered = append(filtered, m)
		}
	}
	if len(filtered) > 0 {
		parts = append(parts, p.Dim("("+strings.Join(filtered, ", ")+")"))
	}
	lw.println(strings.Join(parts, "  "))
}

func writeSectionTitle(lw *lineWriter, p Palette, title string) {
	lw.println()
	lw.println(p.Bold(title))
}

func writeTakeaway(lw *lineWriter, p Palette, text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	lw.printf("  %s\n", p.Dim(text))
}

func writeFindingsCompact(lw *lineWriter, p Palette, findings []model.Finding, includeScope bool, emptyMsg string) {
	if len(findings) == 0 {
		lw.printf("  %s %s\n", p.Green("✓"), emptyMsg)
		return
	}
	for _, f := range findings {
		scope := ""
		if includeScope && f.Scope != "" {
			scope = " " + p.Dim("["+f.Scope+"]")
		}
		lw.printf("  %s %s%s\n", p.Severity(f.Severity), p.Bold(f.Title), scope)
		detail := compactSentence(f.Explanation)
		if f.Remediation != "" {
			rem := compactSentence(f.Remediation)
			if detail != "" {
				lw.printf("    %s %s\n", detail, p.Dim("Fix: "+rem))
			} else {
				lw.printf("    %s\n", p.Dim("Fix: "+rem))
			}
		} else if detail != "" {
			lw.printf("    %s\n", p.Dim(detail))
		}
	}
}

func compactSentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.Join(strings.Fields(s), " ")
}

func truncateCell(s string, maxRunes int) string {
	s = compactSentence(s)
	runes := []rune(s)
	if len(runes) <= maxRunes || maxRunes <= 1 {
		return s
	}
	return strings.TrimRight(string(runes[:maxRunes-1]), " ,;") + "…"
}

func writeErrorsCompact(lw *lineWriter, p Palette, errs []string) {
	if len(errs) == 0 {
		return
	}
	writeSectionTitle(lw, p, "Errors")
	for _, e := range errs {
		lw.printf("  %s %s\n", p.Red("✗"), e)
	}
}

// FormatTLS writes a concise, scannable human-readable TLS report to w.
func FormatTLS(w io.Writer, r *tlsanalysis.Report, opts Options) error {
	if r == nil {
		return nil
	}
	lw := &lineWriter{w: w}
	p := Palette{Enabled: opts.Color}

	var meta []string
	if r.Negotiated != nil {
		if r.Negotiated.PeerIP != "" {
			meta = append(meta, r.Negotiated.PeerIP)
		}
		if r.Negotiated.ALPN != "" {
			meta = append(meta, "alpn: "+r.Negotiated.ALPN)
		}
	}
	writeHeader(lw, p, "tls", r.Target, meta...)

	// Negotiated
	writeSectionTitle(lw, p, "Negotiated")
	if r.Negotiated == nil {
		lw.printf("  %s\n", p.Dim("Unavailable."))
	} else {
		n := r.Negotiated
		kex := n.KeyExchange
		if n.KeyExchangeCategory != "" {
			kex += " (" + formatClassLabel(n.KeyExchangeCategory) + ")"
		}
		if isPQCategory(n.KeyExchangeCategory) {
			kex = p.Cyan(kex)
		}
		if n.HelloRetryRequest {
			kex += " " + p.Yellow("[HRR]")
		}
		lw.printf("  %s %s %s %s %s\n",
			p.Bold(n.Version),
			p.Dim("|"),
			n.CipherSuite,
			p.Dim("|"),
			kex,
		)
	}

	// Protocols
	writeSectionTitle(lw, p, "Protocols")
	if len(r.Versions) == 0 {
		lw.printf("  %s\n", p.Dim("None probed."))
	} else {
		tbl := NewTable(p, "PROTOCOL", "STATUS", "NOTES")
		for _, v := range r.Versions {
			var notes []string
			if v.Negotiated {
				notes = append(notes, p.Cyan("default"))
			}
			if v.Insecure && v.Status == model.ProbeSupported {
				notes = append(notes, p.Red("insecure"))
			} else if v.Deprecated && v.Status == model.ProbeSupported {
				notes = append(notes, p.Yellow("deprecated"))
			} else if v.Deprecated {
				notes = append(notes, p.Dim("deprecated"))
			}
			tbl.AddRow(v.Version, p.Status(string(v.Status)), strings.Join(notes, ", "))
		}
		lw.table(tbl)
		writeTakeaway(lw, p, protocolsTakeaway(r.Versions))
	}

	// Key Exchange
	writeSectionTitle(lw, p, "Key Exchange")
	if len(r.KeyExchangeGroups) == 0 {
		lw.printf("  %s\n", p.Dim("None probed."))
	} else {
		tbl := NewTable(p, "GROUP", "CLASS", "STATUS")
		for _, g := range r.KeyExchangeGroups {
			name := g.Name
			if g.Status == model.ProbeSupported && (g.PostQuantum || isPQCategory(g.Category)) {
				name = p.Cyan(name)
			}
			statusCell := p.Status(string(g.Status))
			var extras []string
			if g.Negotiated {
				extras = append(extras, p.Cyan("default"))
			}
			if g.CNSA2Approved && g.Status == model.ProbeSupported {
				extras = append(extras, p.Green("CNSA 2.0"))
			}
			if g.HelloRetryRequest && g.Status == model.ProbeSupported {
				extras = append(extras, p.Yellow("HRR"))
			}
			if len(extras) > 0 {
				statusCell += " " + p.Dim("(") + strings.Join(extras, ", ") + p.Dim(")")
			}
			tbl.AddRow(name, styleClassLabel(p, g.Category), statusCell)
		}
		lw.table(tbl)
		writeTakeaway(lw, p, keyExchangeTakeaway(r.KeyExchangeGroups, r.Negotiated))
	}

	// Cipher Suites (supported + inconclusive only)
	writeSectionTitle(lw, p, "Cipher Suites")
	var shownCiphers []tlsprobe.CipherProbe
	for _, c := range r.CipherSuites {
		if c.Status == model.ProbeSupported || c.Status == model.ProbeInconclusive {
			shownCiphers = append(shownCiphers, c)
		}
	}
	if len(shownCiphers) == 0 {
		lw.printf("  %s\n", p.Dim("No supported cipher suites observed."))
	} else {
		tbl := NewTable(p, "PROTOCOL", "CIPHER SUITE", "STRENGTH")
		for _, c := range shownCiphers {
			tbl.AddRow(c.TLSVersion, c.Name, formatCipherStrength(p, c))
		}
		lw.table(tbl)
		writeTakeaway(lw, p, cipherSuitesTakeaway(shownCiphers))
	}

	// Findings
	writeSectionTitle(lw, p, "Findings")
	writeFindingsCompact(lw, p, r.Findings, false, "No TLS issues found.")

	writeErrorsCompact(lw, p, r.Errors)
	return lw.err
}

func formatCipherStrength(p Palette, c tlsprobe.CipherProbe) string {
	if c.Status == model.ProbeInconclusive {
		return p.Yellow("? Inconclusive")
	}
	var label string
	switch {
	case c.Insecure:
		label = p.Red("Insecure")
	case c.Weak:
		label = p.Yellow("Weak")
	case !c.ForwardSecrecy:
		label = p.Yellow("No PFS")
	case c.AEAD && c.ForwardSecrecy:
		var attrs []string
		attrs = append(attrs, "AEAD", "PFS")
		if c.CNSA2Approved {
			attrs = append(attrs, "CNSA 2.0")
		}
		label = p.Green("Strong") + " " + p.Dim("("+strings.Join(attrs, ", ")+")")
	default:
		label = "Standard"
	}
	if c.Negotiated {
		label += " " + p.Cyan("(default)")
	}
	return label
}

func protocolsTakeaway(versions []tlsprobe.VersionProbe) string {
	var supported, deprecated []string
	hasTLS13 := false
	for _, v := range versions {
		if v.Status == model.ProbeSupported {
			supported = append(supported, v.Version)
			if v.Version == "TLS 1.3" {
				hasTLS13 = true
			}
			if v.Deprecated || v.Insecure {
				deprecated = append(deprecated, v.Version)
			}
		}
	}
	if len(supported) == 0 {
		return "No supported TLS protocol versions were confirmed."
	}
	if len(deprecated) > 0 {
		return fmt.Sprintf("Deprecated protocol(s) enabled (%s); disable legacy versions and prefer TLS 1.3.", strings.Join(deprecated, ", "))
	}
	if hasTLS13 {
		return fmt.Sprintf("Supports %s with no deprecated protocols enabled.", strings.Join(supported, " and "))
	}
	return fmt.Sprintf("Supports %s only; enable TLS 1.3 for modern security and post-quantum key exchange.", strings.Join(supported, ", "))
}

func keyExchangeTakeaway(groups []tlsprobe.GroupProbe, negotiated *tlsprobe.NegotiatedHandshake) string {
	var pqSupported []string
	var classicalCount int
	for _, g := range groups {
		if g.Status != model.ProbeSupported {
			continue
		}
		if g.PostQuantum || isPQCategory(g.Category) {
			pqSupported = append(pqSupported, g.Name)
		} else {
			classicalCount++
		}
	}
	if negotiated != nil && isPQCategory(negotiated.KeyExchangeCategory) {
		return fmt.Sprintf("Negotiates %s (%s) by default, protecting key exchange against harvest-now-decrypt-later.",
			negotiated.KeyExchange, formatClassLabel(negotiated.KeyExchangeCategory))
	}
	if len(pqSupported) > 0 {
		return fmt.Sprintf("Supports post-quantum key exchange (%s), though a classical group was negotiated by default.", strings.Join(pqSupported, ", "))
	}
	if classicalCount > 0 {
		return "Only classical key exchange groups are supported; no post-quantum key exchange detected."
	}
	return "No supported key exchange groups were confirmed."
}

func cipherSuitesTakeaway(ciphers []tlsprobe.CipherProbe) string {
	var supported, weakOrInsecure, noPFS, cnsa2 int
	for _, c := range ciphers {
		if c.Status != model.ProbeSupported {
			continue
		}
		supported++
		if c.Weak || c.Insecure {
			weakOrInsecure++
		}
		if !c.ForwardSecrecy {
			noPFS++
		}
		if c.CNSA2Approved {
			cnsa2++
		}
	}
	if supported == 0 {
		return "No supported cipher suites were confirmed."
	}
	if weakOrInsecure > 0 || noPFS > 0 {
		return fmt.Sprintf("%d supported cipher suite(s); includes weak or non-PFS suites that should be removed.", supported)
	}
	if cnsa2 > 0 {
		return fmt.Sprintf("%d supported cipher suite(s); all provide AEAD and forward secrecy (%d CNSA 2.0 approved).", supported, cnsa2)
	}
	return fmt.Sprintf("%d supported cipher suite(s); all provide AEAD and forward secrecy.", supported)
}

func isPresentedChainTimeValid(chain []*certutil.CertRecord) bool {
	if len(chain) == 0 {
		return false
	}
	for _, c := range chain {
		if c != nil && c.ValidityStatus != "valid" {
			return false
		}
	}
	return true
}

func shortCertName(rec *certutil.CertRecord) string {
	if rec == nil {
		return "unknown"
	}
	if rec.SubjectCN != "" {
		return rec.SubjectCN
	}
	return rec.Subject
}

func shortIssuerName(rec *certutil.CertRecord) string {
	if rec == nil {
		return "unknown"
	}
	if rec.IssuerCN != "" {
		return rec.IssuerCN
	}
	return rec.Issuer
}

func formatPublicKeyShort(rec *certutil.CertRecord) string {
	if rec == nil {
		return ""
	}
	if rec.PublicKeyParameters != "" && rec.PublicKeyParameters != rec.PublicKeyAlgorithm {
		return rec.PublicKeyAlgorithm + " " + rec.PublicKeyParameters
	}
	if rec.PublicKeyBits > 0 && rec.PublicKeyAlgorithm == "RSA" {
		return fmt.Sprintf("RSA %d", rec.PublicKeyBits)
	}
	return rec.PublicKeyAlgorithm
}

// FormatCert writes a concise, scannable human-readable certificate chain report to w.
func FormatCert(w io.Writer, r *certanalysis.Report, opts Options) error {
	if r == nil {
		return nil
	}
	lw := &lineWriter{w: w}
	p := Palette{Enabled: opts.Color}

	writeHeader(lw, p, "cert", r.Target)

	// Trust status bar
	writeSectionTitle(lw, p, "Trust")
	chainValid := isPresentedChainTimeValid(r.PresentedChain)
	sep := " " + p.Dim("|") + " "
	lw.printf("  Valid %s%sHostname %s%sMozilla %s%sSystem %s%sPresented Chain %s\n",
		p.Check(chainValid), sep,
		p.Check(r.Trust.HostnameValid), sep,
		p.Check(r.Trust.MozillaTrusted), sep,
		p.Check(r.Trust.SystemTrusted), sep,
		p.Check(r.Trust.PresentedChainOnlyTrusted),
	)

	// Presented Chain
	writeSectionTitle(lw, p, "Presented Chain")
	if len(r.PresentedChain) == 0 {
		lw.printf("  %s\n", p.Dim("No certificates presented by the server."))
	} else {
		tbl := NewTable(p, "#", "ROLE", "SUBJECT", "ISSUER", "KEY", "SIGNATURE", "EXPIRES")
		for _, rec := range r.PresentedChain {
			if rec == nil {
				continue
			}
			exp := formatExpiryCell(p, rec)
			tbl.AddRow(
				fmt.Sprintf("%d", rec.Position),
				rec.Role,
				shortCertName(rec),
				shortIssuerName(rec),
				formatPublicKeyShort(rec),
				rec.SignatureAlgorithm,
				exp,
			)
		}
		lw.table(tbl)

		// Concise SANs & SHA-256 summary per certificate
		for _, rec := range r.PresentedChain {
			if rec == nil {
				continue
			}
			var details []string
			if len(rec.SANs) > 0 {
				details = append(details, "SANs: "+formatSANsCompact(rec.SANs, 4))
			}
			if rec.SHA256Fingerprint != "" {
				details = append(details, "SHA-256: "+rec.SHA256Fingerprint)
			}
			if len(details) > 0 {
				lw.printf("  %s %s\n", p.Dim(fmt.Sprintf("[%d]", rec.Position)), p.Dim(strings.Join(details, "  |  ")))
			}
			if opts.ShowPEM && rec.PEM != "" {
				for _, line := range strings.Split(strings.TrimRight(rec.PEM, "\n"), "\n") {
					lw.printf("    %s\n", line)
				}
			}
		}
	}

	// Reconstructed Paths
	writeSectionTitle(lw, p, "Reconstructed Paths")
	if len(r.ReconstructedPaths) == 0 {
		lw.printf("  %s\n", p.Dim("No candidate paths could be reconstructed."))
	} else {
		for _, path := range r.ReconstructedPaths {
			badges := fmt.Sprintf("[Mozilla %s, System %s]", p.Check(path.TrustedByMozilla), p.Check(path.TrustedBySystem))
			if path.HasCrossSigned {
				badges += " " + p.Yellow("[cross-signed]")
			}
			var hops []string
			for _, node := range path.Certificates {
				if node.IsMissing {
					hops = append(hops, p.Red(fmt.Sprintf("missing (%s)", node.MissingSubject)))
					continue
				}
				rec := node.CertRecord
				if rec == nil {
					continue
				}
				hop := fmt.Sprintf("%s (%s)", rec.Role, shortCertName(rec))
				var tags []string
				if node.InPresentedChain && rec.Role != "leaf" {
					tags = append(tags, "presented")
				} else if !node.InPresentedChain && rec.Source != "" {
					tags = append(tags, rec.Source)
				}
				if rec.TrustedAnchor {
					tags = append(tags, "trusted")
				}
				if len(tags) > 0 {
					hop += " " + p.Dim("["+strings.Join(tags, ", ")+"]")
				}
				hops = append(hops, hop)
			}
			lw.printf("  %s %s: %s\n",
				p.Bold(fmt.Sprintf("Path %d", path.PathIndex+1)),
				badges,
				strings.Join(hops, " "+p.Dim("->")+" "),
			)
		}
		writeTakeaway(lw, p, certPathsTakeaway(r))
	}

	// Findings
	writeSectionTitle(lw, p, "Findings")
	writeFindingsCompact(lw, p, r.Findings, true, "No certificate issues found.")

	// Only show a 1-line warning if a bundle source failed to load.
	var failedSources []string
	for _, src := range r.BundleSources {
		if src.Error != "" {
			failedSources = append(failedSources, fmt.Sprintf("%s (%s)", src.Name, src.Error))
		}
	}
	if len(failedSources) > 0 {
		lw.println()
		lw.printf("  %s Bundle source warning: %s\n", p.Yellow("!"), strings.Join(failedSources, "; "))
	}

	writeErrorsCompact(lw, p, r.Errors)
	return lw.err
}

func formatExpiryCell(p Palette, rec *certutil.CertRecord) string {
	dateStr := formatDateUTC(rec.NotAfter)
	switch rec.ValidityStatus {
	case "expired":
		return p.Red(fmt.Sprintf("%s (expired)", dateStr))
	case "not_yet_valid":
		return p.Red(fmt.Sprintf("%s (not yet valid)", dateStr))
	default:
		text := fmt.Sprintf("%s (%dd)", dateStr, rec.DaysUntilExpiry)
		if rec.DaysUntilExpiry <= 30 {
			return p.Yellow(text)
		}
		return p.Green(text)
	}
}

func formatSANsCompact(sans []string, limit int) string {
	cleaned := make([]string, 0, len(sans))
	for _, s := range sans {
		cleaned = append(cleaned, strings.TrimPrefix(s, "DNS:"))
	}
	if len(cleaned) <= limit {
		return strings.Join(cleaned, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(cleaned[:limit], ", "), len(cleaned)-limit)
}

func certPathsTakeaway(r *certanalysis.Report) string {
	trustedCount := 0
	usesExternal := false
	for _, path := range r.ReconstructedPaths {
		if path.Complete && (path.TrustedByMozilla || path.TrustedBySystem) {
			trustedCount++
		}
		if path.UsesExternalCerts {
			usesExternal = true
		}
	}
	if trustedCount == 0 {
		return "No trusted certificate path could be reconstructed against Mozilla or system root stores."
	}
	if !r.Trust.PresentedChainOnlyTrusted && usesExternal {
		return fmt.Sprintf("%d trusted path(s) reconstructed, but the server omitted required intermediate certificate(s).", trustedCount)
	}
	if r.Trust.MozillaTrusted && r.Trust.SystemTrusted {
		return fmt.Sprintf("%d complete trust path(s) reconstructed and trusted by both Mozilla and system root stores.", trustedCount)
	}
	return fmt.Sprintf("%d trusted path(s) reconstructed.", trustedCount)
}

// FormatPQC writes a concise, scannable human-readable post-quantum and CNSA 2.0 report to w.
func FormatPQC(w io.Writer, r *pqcanalysis.Report, opts Options) error {
	if r == nil {
		return nil
	}
	lw := &lineWriter{w: w}
	p := Palette{Enabled: opts.Color}

	writeHeader(lw, p, "pqc", r.Target)

	// Post-Quantum Readiness scorecard
	writeSectionTitle(lw, p, "Post-Quantum Readiness")
	score := NewTable(p, "AREA", "STATUS", "OBSERVED")
	score.AddRow("Key Establishment", formatKEXReadinessStatus(p, r.KeyEstablishment.Status), formatKEXObserved(r.KeyEstablishment))
	score.AddRow("Authentication", formatAuthReadinessStatus(p, r.Authentication.QuantumResistantAuth), formatAuthObserved(r.Authentication))
	score.AddRow("Certificate Chain", formatChainReadinessStatus(p, r.CertificateChain.OverallStatus), formatChainObserved(r.CertificateChain))
	lw.table(score)
	writeTakeaway(lw, p, pqcReadinessTakeaway(r))

	// CNSA 2.0 Assessment
	writeSectionTitle(lw, p, "CNSA 2.0 Assessment")
	if len(r.CNSA2.Criteria) == 0 {
		lw.printf("  %s\n", p.Dim("No criteria evaluated."))
	} else {
		tbl := NewTable(p, "CRITERION", "REQUIREMENT", "OBSERVED", "STATUS")
		for _, c := range r.CNSA2.Criteria {
			tbl.AddRow(c.Name, truncateCell(c.Requirement, 44), truncateCell(c.Observed, 48), p.Status(string(c.Status)))
		}
		lw.table(tbl)
	}
	writeTakeaway(lw, p, "Evaluated against NSA CNSA 2.0 (FAQ v2.2); remote inspection is a technical assessment, not formal compliance certification.")

	// Findings
	writeSectionTitle(lw, p, "Findings")
	writeFindingsCompact(lw, p, r.Findings, false, "No PQC issues found.")

	writeErrorsCompact(lw, p, r.Errors)
	return lw.err
}

func formatKEXReadinessStatus(p Palette, status string) string {
	switch status {
	case "pure_pq":
		return p.Green("✓ Pure PQ")
	case "hybrid_pq":
		return p.Cyan("✓ Hybrid PQ")
	case "experimental_pq":
		return p.Yellow("~ Experimental")
	case "classical_only":
		return p.Yellow("✗ Classical only")
	default:
		if status == "" {
			return p.Dim("? Unknown")
		}
		return status
	}
}

func formatKEXObserved(k pqcanalysis.KeyEstablishmentAssessment) string {
	var parts []string
	if k.NegotiatedGroup != "" {
		parts = append(parts, k.NegotiatedGroup+" (default)")
	}
	seen := map[string]bool{k.NegotiatedGroup: true}
	for _, g := range append(append([]string(nil), k.SupportedPurePQ...), k.SupportedHybridPQ...) {
		if !seen[g] {
			parts = append(parts, g)
			seen[g] = true
		}
	}
	if len(parts) == 0 && len(k.SupportedClassical) > 0 {
		return strings.Join(k.SupportedClassical, ", ")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func formatAuthReadinessStatus(p Palette, qr bool) string {
	if qr {
		return p.Green("✓ Quantum-resistant")
	}
	return p.Yellow("✗ Classical only")
}

func formatAuthObserved(a pqcanalysis.AuthenticationAssessment) string {
	if a.LeafPublicKey != "" && a.LeafSignature != "" {
		return a.LeafPublicKey + " / " + a.LeafSignature
	}
	if a.LeafPublicKey != "" {
		return a.LeafPublicKey
	}
	if a.LeafSignature != "" {
		return a.LeafSignature
	}
	return "unknown"
}

func formatChainReadinessStatus(p Palette, status string) string {
	switch status {
	case "full_pq", "pure_pq":
		return p.Green("✓ Full PQ")
	case "partial_pq", "hybrid_pq":
		return p.Yellow("~ Partial PQ")
	case "classical_only":
		return p.Yellow("✗ Classical only")
	default:
		if status == "" {
			return p.Dim("? Unknown")
		}
		return status
	}
}

func formatChainObserved(c pqcanalysis.CertChainPQCAssessment) string {
	var parts []string
	if c.Leaf.Algorithm != "" {
		parts = append(parts, "leaf: "+c.Leaf.Algorithm)
	}
	if len(c.Intermediates) > 0 && c.Intermediates[0].Algorithm != "" {
		parts = append(parts, "interm: "+c.Intermediates[0].Algorithm)
	}
	if len(c.Roots) > 0 && c.Roots[0].Algorithm != "" {
		parts = append(parts, "root: "+c.Roots[0].Algorithm)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func pqcReadinessTakeaway(r *pqcanalysis.Report) string {
	switch r.KeyEstablishment.Status {
	case "pure_pq":
		if r.Authentication.QuantumResistantAuth {
			return "Both key establishment and server authentication use post-quantum cryptography."
		}
		return "Pure post-quantum key exchange is enabled, while server authentication and X.509 certificates remain classical."
	case "hybrid_pq":
		if r.Authentication.QuantumResistantAuth {
			return "Hybrid post-quantum key exchange and quantum-resistant authentication are enabled."
		}
		return "Hybrid post-quantum key exchange protects against harvest-now-decrypt-later, while server authentication and X.509 certificates remain classical."
	case "experimental_pq":
		return "Only experimental post-quantum key exchange was detected; upgrade to standardized ML-KEM groups while certificates remain classical."
	default:
		return "No post-quantum key exchange or authentication detected; both key establishment and X.509 certificates are classical."
	}
}
