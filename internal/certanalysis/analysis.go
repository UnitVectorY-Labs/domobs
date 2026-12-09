// Package certanalysis performs pure X.509 certificate chain reconstruction,
// trust validation, cross-signed path detection, and security finding analysis.
package certanalysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certbundle"
	"github.com/UnitVectorY-Labs/domobs/internal/certutil"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
)

const (
	maxChainDepth         = 10
	maxReconstructedPaths = 16
	maxAIAFetches         = 5
	maxAIADepth           = 6
	expiringSoonDays      = 30
)

// Input holds all inputs required for pure certificate chain analysis.
type Input struct {
	Target        *target.Target
	ObservedAt    time.Time
	Presented     []*x509.Certificate
	Candidates    []*certbundle.BundleCert
	MozillaRoots  *x509.CertPool
	SystemRoots   *x509.CertPool
	BundleSources []certbundle.SourceStatus
	IncludePEM    bool
	FetchAIA      func(ctx context.Context, url string) ([]*certbundle.BundleCert, error)
}

// ChainNode represents a single certificate (or missing issuer placeholder)
// within a reconstructed certificate chain path.
type ChainNode struct {
	*certutil.CertRecord
	InPresentedChain bool   `json:"in_presented_chain"`
	CrossSignedGroup int    `json:"cross_signed_group,omitempty"`
	IsMissing        bool   `json:"is_missing,omitempty"`
	MissingSubject   string `json:"missing_subject,omitempty"`
}

// ReconstructedPath represents one candidate validation path from the leaf
// certificate upward toward a self-signed root.
type ReconstructedPath struct {
	PathIndex         int         `json:"path_index"`
	Complete          bool        `json:"complete"`
	TrustedByMozilla  bool        `json:"trusted_by_mozilla"`
	TrustedBySystem   bool        `json:"trusted_by_system"`
	UsesExternalCerts bool        `json:"uses_external_certs"`
	HasCrossSigned    bool        `json:"has_cross_signed"`
	Certificates      []ChainNode `json:"certificates"`
	MissingIssuer     string      `json:"missing_issuer,omitempty"`
}

// TrustValidation summarizes trust store and hostname verification outcomes.
type TrustValidation struct {
	MozillaTrusted            bool   `json:"mozilla_trusted"`
	MozillaError              string `json:"mozilla_error,omitempty"`
	SystemTrusted             bool   `json:"system_trusted"`
	SystemError               string `json:"system_error,omitempty"`
	PresentedChainOnlyTrusted bool   `json:"presented_chain_only_trusted"`
	HostnameValid             bool   `json:"hostname_valid"`
	HostnameError             string `json:"hostname_error,omitempty"`
}

// Report is the complete structured output of certificate chain analysis.
type Report struct {
	model.ObservationMeta
	PresentedChain     []*certutil.CertRecord    `json:"presented_chain"`
	ReconstructedPaths []ReconstructedPath       `json:"reconstructed_paths"`
	Trust              TrustValidation           `json:"trust"`
	Findings           []model.Finding           `json:"findings"`
	BundleSources      []certbundle.SourceStatus `json:"bundle_sources,omitempty"`
	Limitations        []string                  `json:"limitations"`
	Errors             []string                  `json:"errors,omitempty"`
}

type candidateEntry struct {
	cert          *x509.Certificate
	sha256Hex     string
	source        string
	trustedAnchor bool
	inPresented   bool
}

type candidateIndex struct {
	byHash       map[string]*candidateEntry
	bySKI        map[string][]*candidateEntry
	byRawSubject map[string][]*candidateEntry
}

func newCandidateIndex() *candidateIndex {
	return &candidateIndex{
		byHash:       make(map[string]*candidateEntry),
		bySKI:        make(map[string][]*candidateEntry),
		byRawSubject: make(map[string][]*candidateEntry),
	}
}

func (idx *candidateIndex) add(cert *x509.Certificate, source string, trustedAnchor, inPresented bool) *candidateEntry {
	if cert == nil {
		return nil
	}
	h := certHashHex(cert.Raw)
	if existing, ok := idx.byHash[h]; ok {
		if inPresented {
			existing.inPresented = true
			existing.source = "server-presented"
		}
		if trustedAnchor {
			existing.trustedAnchor = true
			if !existing.inPresented && source != "" {
				existing.source = source
			}
		}
		return existing
	}

	entry := &candidateEntry{
		cert:          cert,
		sha256Hex:     h,
		source:        source,
		trustedAnchor: trustedAnchor,
		inPresented:   inPresented,
	}
	idx.byHash[h] = entry

	if len(cert.SubjectKeyId) > 0 {
		ski := hex.EncodeToString(cert.SubjectKeyId)
		idx.bySKI[ski] = append(idx.bySKI[ski], entry)
	}
	if len(cert.RawSubject) > 0 {
		subj := string(cert.RawSubject)
		idx.byRawSubject[subj] = append(idx.byRawSubject[subj], entry)
	}
	return entry
}

func (idx *candidateIndex) findValidIssuers(child *x509.Certificate, visited map[string]bool) []*candidateEntry {
	seen := make(map[string]struct{})
	var candidates []*candidateEntry

	// Prefer AKI -> SKI lookup first.
	if len(child.AuthorityKeyId) > 0 {
		aki := hex.EncodeToString(child.AuthorityKeyId)
		for _, cand := range idx.bySKI[aki] {
			if visited[cand.sha256Hex] {
				continue
			}
			if _, ok := seen[cand.sha256Hex]; ok {
				continue
			}
			seen[cand.sha256Hex] = struct{}{}
			candidates = append(candidates, cand)
		}
	}

	// Also check RawIssuer -> RawSubject lookup.
	if len(child.RawIssuer) > 0 {
		issuerKey := string(child.RawIssuer)
		for _, cand := range idx.byRawSubject[issuerKey] {
			if visited[cand.sha256Hex] {
				continue
			}
			if _, ok := seen[cand.sha256Hex]; ok {
				continue
			}
			seen[cand.sha256Hex] = struct{}{}
			candidates = append(candidates, cand)
		}
	}

	// Cryptographically verify every candidate issuer.
	var valid []*candidateEntry
	for _, cand := range candidates {
		if certutil.VerifySignatureFrom(child, cand.cert) {
			valid = append(valid, cand)
		}
	}
	return valid
}

type rawPath struct {
	entries       []*candidateEntry
	complete      bool
	missingIssuer string
}

// Analyze performs chain reconstruction, trust validation, cross-signed
// detection, and finding generation for the given certificate observation input.
func Analyze(ctx context.Context, in Input) *Report {
	now := in.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	report := &Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "cert",
			ObservedAt:      now.UTC(),
			Target:          in.Target,
		},
		PresentedChain:     make([]*certutil.CertRecord, 0, len(in.Presented)),
		ReconstructedPaths: make([]ReconstructedPath, 0),
		Findings:           make([]model.Finding, 0),
		BundleSources:      append([]certbundle.SourceStatus(nil), in.BundleSources...),
		Limitations:        make([]string, 0),
	}

	if in.MozillaRoots == nil {
		report.Limitations = append(report.Limitations, "Mozilla CCADB root bundle was not loaded; Mozilla trust validation could not be performed.")
	}
	if in.SystemRoots == nil {
		report.Limitations = append(report.Limitations, "System root certificate pool was unavailable; OS trust validation could not be performed.")
	}

	if len(in.Presented) == 0 {
		report.Errors = append(report.Errors, "no certificates were presented by the server")
		return report
	}

	// Build candidate index from presented certificates and external bundle candidates.
	idx := newCandidateIndex()
	for _, cert := range in.Presented {
		idx.add(cert, "server-presented", false, true)
	}
	for _, bc := range in.Candidates {
		if bc == nil || bc.Cert == nil {
			continue
		}
		idx.add(bc.Cert, bc.Source, bc.TrustedAnchor, false)
	}

	// Extract presented chain records in exact server-presented order.
	for i, cert := range in.Presented {
		rec := certutil.Extract(cert, now, in.IncludePEM)
		if rec == nil {
			continue
		}
		rec.Position = i
		rec.Source = "server-presented"
		if entry, ok := idx.byHash[rec.SHA256Hex]; ok && entry.trustedAnchor {
			rec.TrustedAnchor = true
		}
		report.PresentedChain = append(report.PresentedChain, rec)
	}

	// Select leaf certificate: first non-CA cert, or presented[0] if all are CA/self-signed.
	leafIdx := 0
	for i, cert := range in.Presented {
		if !(cert.BasicConstraintsValid && cert.IsCA) {
			leafIdx = i
			break
		}
	}
	leafCert := in.Presented[leafIdx]
	leafEntry := idx.byHash[certHashHex(leafCert.Raw)]

	// Reconstruct all candidate paths via DFS with per-branch cycle detection.
	var paths []rawPath
	aiaFetchCount := 0
	attemptedAIA := make(map[string]bool)
	hitPathLimit := false
	hitAIALimit := false

	var dfs func(curr *candidateEntry, path []*candidateEntry, visited map[string]bool)
	dfs = func(curr *candidateEntry, path []*candidateEntry, visited map[string]bool) {
		if len(paths) >= maxReconstructedPaths {
			hitPathLimit = true
			return
		}

		if certutil.IsSignatureSelfSigned(curr.cert) {
			cloned := append([]*candidateEntry(nil), path...)
			paths = append(paths, rawPath{
				entries:  cloned,
				complete: true,
			})
			return
		}

		if len(path) >= maxChainDepth {
			cloned := append([]*candidateEntry(nil), path...)
			paths = append(paths, rawPath{
				entries:       cloned,
				complete:      false,
				missingIssuer: curr.cert.Issuer.String(),
			})
			return
		}

		issuers := idx.findValidIssuers(curr.cert, visited)

		// Attempt AIA fetch if no local/cached issuer was found.
		if len(issuers) == 0 && in.FetchAIA != nil && len(curr.cert.IssuingCertificateURL) > 0 && len(path) <= maxAIADepth {
			for _, aiaURL := range curr.cert.IssuingCertificateURL {
				if attemptedAIA[aiaURL] {
					continue
				}
				if aiaFetchCount >= maxAIAFetches {
					hitAIALimit = true
					break
				}
				attemptedAIA[aiaURL] = true
				aiaFetchCount++

				fetched, err := in.FetchAIA(ctx, aiaURL)
				if err != nil {
					report.Limitations = append(report.Limitations, fmt.Sprintf("AIA fetch failed for %s: %v", aiaURL, err))
					continue
				}
				for _, fc := range fetched {
					if fc == nil || fc.Cert == nil {
						continue
					}
					// If this certificate is already indexed (e.g., as a trusted root anchor),
					// reuse the existing entry to preserve its provenance and trust status.
					if _, exists := idx.byHash[certHashHex(fc.Cert.Raw)]; exists {
						continue
					}
					// AIA-fetched certificates are NEVER elevated to trusted anchors.
					idx.add(fc.Cert, fc.Source, false, false)
				}
			}
			issuers = idx.findValidIssuers(curr.cert, visited)
		}

		if len(issuers) == 0 {
			cloned := append([]*candidateEntry(nil), path...)
			paths = append(paths, rawPath{
				entries:       cloned,
				complete:      false,
				missingIssuer: curr.cert.Issuer.String(),
			})
			return
		}

		for _, issuer := range issuers {
			if len(paths) >= maxReconstructedPaths {
				hitPathLimit = true
				return
			}
			nextVisited := make(map[string]bool, len(visited)+1)
			for k, v := range visited {
				nextVisited[k] = v
			}
			nextVisited[issuer.sha256Hex] = true

			nextPath := make([]*candidateEntry, len(path)+1)
			copy(nextPath, path)
			nextPath[len(path)] = issuer

			dfs(issuer, nextPath, nextVisited)
		}
	}

	dfs(leafEntry, []*candidateEntry{leafEntry}, map[string]bool{leafEntry.sha256Hex: true})

	if hitPathLimit {
		report.Limitations = append(report.Limitations, fmt.Sprintf("Path reconstruction reached the maximum limit of %d paths; additional alternative paths may exist.", maxReconstructedPaths))
	}
	if hitAIALimit {
		report.Limitations = append(report.Limitations, fmt.Sprintf("AIA certificate fetching reached the maximum limit of %d requests.", maxAIAFetches))
	}

	// Build ReconstructedPath structs and evaluate per-path trust.
	reconstructed := make([]ReconstructedPath, 0, len(paths))
	for _, rp := range paths {
		nodes := make([]ChainNode, 0, len(rp.entries)+1)
		usesExternalInterm := false
		pathInterms := x509.NewCertPool()

		for pos, entry := range rp.entries {
			rec := certutil.Extract(entry.cert, now, in.IncludePEM)
			rec.Position = pos
			rec.Source = entry.source
			rec.TrustedAnchor = entry.trustedAnchor

			if !entry.inPresented && !(rec.IsSelfSigned && rec.IsCA) {
				usesExternalInterm = true
			}
			if pos > 0 && !rec.IsSelfSigned {
				pathInterms.AddCert(entry.cert)
			}

			nodes = append(nodes, ChainNode{
				CertRecord:       rec,
				InPresentedChain: entry.inPresented,
			})
		}

		if !rp.complete {
			nodes = append(nodes, ChainNode{
				InPresentedChain: false,
				IsMissing:        true,
				MissingSubject:   rp.missingIssuer,
			})
		}

		trustedMoz := verifyChainWithoutHostname(leafCert, pathInterms, in.MozillaRoots, now)
		trustedSys := verifyChainWithoutHostname(leafCert, pathInterms, in.SystemRoots, now)

		reconstructed = append(reconstructed, ReconstructedPath{
			Complete:          rp.complete,
			TrustedByMozilla:  trustedMoz,
			TrustedBySystem:   trustedSys,
			UsesExternalCerts: usesExternalInterm,
			Certificates:      nodes,
			MissingIssuer:     rp.missingIssuer,
		})
	}

	// Detect cross-signed certificates across all reconstructed paths.
	tagCrossSigned(reconstructed)

	// Sort reconstructed paths deterministically.
	sortReconstructedPaths(reconstructed)
	for i := range reconstructed {
		reconstructed[i].PathIndex = i
	}
	report.ReconstructedPaths = reconstructed

	// Perform trust and hostname validation.
	report.Trust = evaluateTrust(leafCert, in.Presented, reconstructed, in.Target, in.MozillaRoots, in.SystemRoots, now)

	// Generate structured findings.
	report.Findings = generateFindings(in, report, leafIdx, idx, now)

	return report
}

func verifyChainWithoutHostname(leaf *x509.Certificate, interms, roots *x509.CertPool, now time.Time) bool {
	if leaf == nil || roots == nil {
		return false
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: interms,
		Roots:         roots,
		CurrentTime:   now,
	})
	return err == nil
}

func tagCrossSigned(paths []ReconstructedPath) {
	// Group distinct certificate hashes by (Subject, SPKISHA256Hex).
	groups := make(map[string]map[string]struct{})
	for _, p := range paths {
		for _, node := range p.Certificates {
			if node.IsMissing || node.CertRecord == nil {
				continue
			}
			key := node.Subject + "\x00" + node.SPKISHA256Hex
			if groups[key] == nil {
				groups[key] = make(map[string]struct{})
			}
			groups[key][node.SHA256Hex] = struct{}{}
		}
	}

	var multiKeys []string
	for key, hashes := range groups {
		if len(hashes) > 1 {
			multiKeys = append(multiKeys, key)
		}
	}
	if len(multiKeys) == 0 {
		return
	}
	sort.Strings(multiKeys)

	groupIDs := make(map[string]int, len(multiKeys))
	for i, key := range multiKeys {
		groupIDs[key] = i + 1
	}

	for i := range paths {
		for j := range paths[i].Certificates {
			node := &paths[i].Certificates[j]
			if node.IsMissing || node.CertRecord == nil {
				continue
			}
			key := node.Subject + "\x00" + node.SPKISHA256Hex
			if gid, ok := groupIDs[key]; ok {
				node.CrossSignedGroup = gid
				paths[i].HasCrossSigned = true
			}
		}
	}
}

func sortReconstructedPaths(paths []ReconstructedPath) {
	sort.SliceStable(paths, func(i, j int) bool {
		a, b := paths[i], paths[j]

		aGood := a.Complete && (a.TrustedByMozilla || a.TrustedBySystem)
		bGood := b.Complete && (b.TrustedByMozilla || b.TrustedBySystem)
		if aGood != bGood {
			return aGood
		}

		if a.Complete != b.Complete {
			return a.Complete
		}
		if a.TrustedByMozilla != b.TrustedByMozilla {
			return a.TrustedByMozilla
		}
		if a.TrustedBySystem != b.TrustedBySystem {
			return a.TrustedBySystem
		}

		aExt := countExternalCerts(a)
		bExt := countExternalCerts(b)
		if aExt != bExt {
			return aExt < bExt
		}

		if len(a.Certificates) != len(b.Certificates) {
			return len(a.Certificates) < len(b.Certificates)
		}

		return pathSortKey(a) < pathSortKey(b)
	})
}

func countExternalCerts(p ReconstructedPath) int {
	n := 0
	for _, node := range p.Certificates {
		if node.IsMissing || node.CertRecord == nil {
			continue
		}
		if !node.InPresentedChain && !(node.IsSelfSigned && node.IsCA) {
			n++
		}
	}
	return n
}

func pathSortKey(p ReconstructedPath) string {
	parts := make([]string, 0, len(p.Certificates))
	for _, node := range p.Certificates {
		if node.IsMissing || node.CertRecord == nil {
			parts = append(parts, "missing:"+node.MissingSubject)
			continue
		}
		parts = append(parts, node.SHA256Hex)
	}
	return strings.Join(parts, ",")
}

func evaluateTrust(
	leaf *x509.Certificate,
	presented []*x509.Certificate,
	reconstructed []ReconstructedPath,
	tgt *target.Target,
	mozillaRoots *x509.CertPool,
	systemRoots *x509.CertPool,
	now time.Time,
) TrustValidation {
	tv := TrustValidation{}

	dnsName := ""
	if tgt != nil {
		dnsName = tgt.ASCIIHost
	}

	if dnsName != "" {
		if err := leaf.VerifyHostname(dnsName); err != nil {
			tv.HostnameValid = false
			tv.HostnameError = err.Error()
		} else {
			tv.HostnameValid = true
		}
	} else {
		tv.HostnameValid = true
	}

	presentedInterms := x509.NewCertPool()
	allInterms := x509.NewCertPool()
	leafHash := certHashHex(leaf.Raw)

	for _, c := range presented {
		if c == nil || certHashHex(c.Raw) == leafHash {
			continue
		}
		presentedInterms.AddCert(c)
		allInterms.AddCert(c)
	}

	for _, p := range reconstructed {
		for _, node := range p.Certificates {
			if node.IsMissing || node.CertRecord == nil || node.Cert == nil {
				continue
			}
			if node.SHA256Hex == leafHash || node.IsSelfSigned {
				continue
			}
			allInterms.AddCert(node.Cert)
		}
	}

	// 1. Presented intermediates only against Mozilla or System roots.
	if mozillaRoots != nil {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       dnsName,
			Intermediates: presentedInterms,
			Roots:         mozillaRoots,
			CurrentTime:   now,
		}); err == nil {
			tv.PresentedChainOnlyTrusted = true
		}
	}
	if !tv.PresentedChainOnlyTrusted && systemRoots != nil {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       dnsName,
			Intermediates: presentedInterms,
			Roots:         systemRoots,
			CurrentTime:   now,
		}); err == nil {
			tv.PresentedChainOnlyTrusted = true
		}
	}

	// 2. Presented + reconstructed intermediates against Mozilla roots.
	if mozillaRoots == nil {
		tv.MozillaError = "Mozilla root bundle not loaded"
	} else {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       dnsName,
			Intermediates: allInterms,
			Roots:         mozillaRoots,
			CurrentTime:   now,
		}); err != nil {
			tv.MozillaError = err.Error()
		} else {
			tv.MozillaTrusted = true
		}
	}

	// 3. Presented + reconstructed intermediates against System roots.
	if systemRoots == nil {
		tv.SystemError = "system root pool unavailable"
	} else {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       dnsName,
			Intermediates: allInterms,
			Roots:         systemRoots,
			CurrentTime:   now,
		}); err != nil {
			tv.SystemError = err.Error()
		} else {
			tv.SystemTrusted = true
		}
	}

	return tv
}

type observedCert struct {
	rec             *certutil.CertRecord
	inPresented     bool
	inReconstructed bool
	isLeaf          bool
}

func (o *observedCert) scope() string {
	switch {
	case o.inPresented && o.inReconstructed:
		return "both"
	case o.inPresented:
		return "presented_chain"
	default:
		return "reconstructed_chain"
	}
}

func generateFindings(
	in Input,
	report *Report,
	leafIdx int,
	idx *candidateIndex,
	now time.Time,
) []model.Finding {
	findings := make([]model.Finding, 0)
	leafCert := in.Presented[leafIdx]
	leafHash := certHashHex(leafCert.Raw)

	// Collect unique certificates across presented and reconstructed chains.
	obsMap := make(map[string]*observedCert)
	var obsOrder []string

	addObs := func(rec *certutil.CertRecord, inPresented, inReconstructed bool) {
		if rec == nil {
			return
		}
		o, ok := obsMap[rec.SHA256Hex]
		if !ok {
			o = &observedCert{
				rec:    rec,
				isLeaf: rec.SHA256Hex == leafHash,
			}
			obsMap[rec.SHA256Hex] = o
			obsOrder = append(obsOrder, rec.SHA256Hex)
		}
		if inPresented {
			o.inPresented = true
		}
		if inReconstructed {
			o.inReconstructed = true
		}
	}

	for _, rec := range report.PresentedChain {
		addObs(rec, true, false)
	}
	for _, p := range report.ReconstructedPaths {
		for _, node := range p.Certificates {
			if node.IsMissing || node.CertRecord == nil {
				continue
			}
			addObs(node.CertRecord, node.InPresentedChain, true)
		}
	}

	// Per-certificate validity, signature algorithm, and public key checks.
	for _, h := range obsOrder {
		o := obsMap[h]
		rec := o.rec
		label := certLabel(rec)

		switch rec.ValidityStatus {
		case "expired":
			sev := model.SeverityHigh
			if o.isLeaf {
				sev = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				ID:          "CERT_EXPIRED",
				Severity:    sev,
				Status:      model.FindingConfirmed,
				Title:       fmt.Sprintf("Certificate expired: %s", label),
				Explanation: fmt.Sprintf("The %s certificate (%s) expired on %s.", rec.Role, label, rec.NotAfter.Format(time.RFC3339)),
				Evidence: []string{
					fmt.Sprintf("subject=%s", rec.Subject),
					fmt.Sprintf("not_after=%s", rec.NotAfter.Format(time.RFC3339)),
					fmt.Sprintf("sha256=%s", rec.SHA256Fingerprint),
				},
				Remediation: "Renew and deploy a valid replacement certificate.",
				Scope:       o.scope(),
			})
		case "not_yet_valid":
			findings = append(findings, model.Finding{
				ID:          "CERT_NOT_YET_VALID",
				Severity:    model.SeverityHigh,
				Status:      model.FindingConfirmed,
				Title:       fmt.Sprintf("Certificate not yet valid: %s", label),
				Explanation: fmt.Sprintf("The %s certificate (%s) is not valid until %s.", rec.Role, label, rec.NotBefore.Format(time.RFC3339)),
				Evidence: []string{
					fmt.Sprintf("subject=%s", rec.Subject),
					fmt.Sprintf("not_before=%s", rec.NotBefore.Format(time.RFC3339)),
					fmt.Sprintf("sha256=%s", rec.SHA256Fingerprint),
				},
				Remediation: "Verify server clock synchronization and deploy a certificate valid at the current time.",
				Scope:       o.scope(),
			})
		case "valid":
			if rec.DaysUntilExpiry <= expiringSoonDays {
				sev := model.SeverityLow
				if rec.IsSelfSigned && rec.IsCA {
					sev = model.SeverityInfo
				}
				findings = append(findings, model.Finding{
					ID:          "CERT_EXPIRING_SOON",
					Severity:    sev,
					Status:      model.FindingConfirmed,
					Title:       fmt.Sprintf("Certificate expiring soon (%d days): %s", rec.DaysUntilExpiry, label),
					Explanation: fmt.Sprintf("The %s certificate (%s) expires on %s (%d day(s) remaining).", rec.Role, label, rec.NotAfter.Format(time.RFC3339), rec.DaysUntilExpiry),
					Evidence: []string{
						fmt.Sprintf("subject=%s", rec.Subject),
						fmt.Sprintf("not_after=%s", rec.NotAfter.Format(time.RFC3339)),
						fmt.Sprintf("days_until_expiry=%d", rec.DaysUntilExpiry),
					},
					Remediation: "Plan certificate renewal before expiration.",
					Scope:       o.scope(),
				})
			}
		}

		// Weak signature algorithm on non-root certificates only.
		if rec.SignatureWeak && !(rec.IsSelfSigned && rec.IsCA) {
			findings = append(findings, model.Finding{
				ID:          "CERT_WEAK_SIGNATURE",
				Severity:    model.SeverityHigh,
				Status:      model.FindingConfirmed,
				Title:       fmt.Sprintf("Weak certificate signature algorithm (%s): %s", rec.SignatureAlgorithm, label),
				Explanation: fmt.Sprintf("The %s certificate (%s) is signed using the deprecated or weak algorithm %s.", rec.Role, label, rec.SignatureAlgorithm),
				Evidence: []string{
					fmt.Sprintf("subject=%s", rec.Subject),
					fmt.Sprintf("signature_algorithm=%s", rec.SignatureAlgorithm),
					fmt.Sprintf("sha256=%s", rec.SHA256Fingerprint),
				},
				Remediation: "Reissue the certificate using SHA-256 or stronger (e.g., SHA256-RSA, ECDSA-SHA256/384, or Ed25519).",
				Scope:       o.scope(),
			})
		}

		// Weak public key.
		if rec.PublicKeyWeak {
			findings = append(findings, model.Finding{
				ID:          "CERT_WEAK_PUBLIC_KEY",
				Severity:    model.SeverityHigh,
				Status:      model.FindingConfirmed,
				Title:       fmt.Sprintf("Weak certificate public key (%s %s): %s", rec.PublicKeyAlgorithm, rec.PublicKeyParameters, label),
				Explanation: fmt.Sprintf("The %s certificate (%s) uses a weak public key (%s %s).", rec.Role, label, rec.PublicKeyAlgorithm, rec.PublicKeyParameters),
				Evidence: []string{
					fmt.Sprintf("subject=%s", rec.Subject),
					fmt.Sprintf("public_key=%s %s (%d bits)", rec.PublicKeyAlgorithm, rec.PublicKeyParameters, rec.PublicKeyBits),
					fmt.Sprintf("sha256=%s", rec.SHA256Fingerprint),
				},
				Remediation: "Replace the certificate with at least a 2048-bit RSA key, P-256/P-384 ECDSA key, or Ed25519 key.",
				Scope:       o.scope(),
			})
		}
	}

	// Hostname mismatch.
	if in.Target != nil && in.Target.ASCIIHost != "" && !report.Trust.HostnameValid {
		findings = append(findings, model.Finding{
			ID:          "CERT_HOSTNAME_MISMATCH",
			Severity:    model.SeverityHigh,
			Status:      model.FindingConfirmed,
			Title:       fmt.Sprintf("Certificate does not match target hostname %q", in.Target.ASCIIHost),
			Explanation: fmt.Sprintf("The leaf certificate is not valid for target host %q: %s", in.Target.ASCIIHost, report.Trust.HostnameError),
			Evidence: []string{
				fmt.Sprintf("target_host=%s", in.Target.ASCIIHost),
				fmt.Sprintf("leaf_subject=%s", leafCert.Subject.String()),
				fmt.Sprintf("error=%s", report.Trust.HostnameError),
			},
			Remediation: "Deploy a certificate whose Subject Alternative Names (SANs) include the target hostname or IP address.",
			Scope:       "both",
		})
	}

	// Presented chain structural checks: duplicates, unnecessary root, order, invalid signatures.
	seenPresented := make(map[string]int)
	var dupEvidence []string
	for i, rec := range report.PresentedChain {
		if prevIdx, dup := seenPresented[rec.SHA256Hex]; dup {
			dupEvidence = append(dupEvidence, fmt.Sprintf("position %d duplicates position %d (%s)", i, prevIdx, certLabel(rec)))
		} else {
			seenPresented[rec.SHA256Hex] = i
		}
	}
	if len(dupEvidence) > 0 {
		findings = append(findings, model.Finding{
			ID:          "CERT_DUPLICATE",
			Severity:    model.SeverityLow,
			Status:      model.FindingConfirmed,
			Title:       "Duplicate certificate(s) in presented chain",
			Explanation: "The server presented one or more duplicate certificates in its TLS certificate chain, wasting handshake bytes.",
			Evidence:    dupEvidence,
			Remediation: "Remove duplicate certificates from the server's configured certificate bundle.",
			Scope:       "presented_chain",
		})
	}

	// Unnecessary self-signed root in presented chain (only when chain has >1 cert; never flag absence of root!).
	if len(report.PresentedChain) > 1 {
		var rootEvidence []string
		for _, rec := range report.PresentedChain {
			if rec.IsSelfSigned && rec.IsCA {
				rootEvidence = append(rootEvidence, fmt.Sprintf("position %d: %s", rec.Position, certLabel(rec)))
			}
		}
		if len(rootEvidence) > 0 {
			findings = append(findings, model.Finding{
				ID:          "CERT_UNNECESSARY_ROOT",
				Severity:    model.SeverityInfo,
				Status:      model.FindingConfirmed,
				Title:       "Self-signed root certificate included in presented chain",
				Explanation: "The server sent a self-signed root CA certificate in the TLS handshake. Clients must already hold trusted roots locally, so sending the root adds unnecessary handshake overhead.",
				Evidence:    rootEvidence,
				Remediation: "Configure the server to send only the leaf certificate and required intermediate CA certificate(s).",
				Scope:       "presented_chain",
			})
		}
	}

	// Order and cryptographic link checks on presented chain.
	var orderEvidence []string
	var invalidSigEvidence []string
	if leafIdx != 0 {
		orderEvidence = append(orderEvidence, fmt.Sprintf("leaf certificate is at position %d instead of position 0", leafIdx))
	}
	for i := 0; i < len(in.Presented)-1; i++ {
		child := in.Presented[i]
		next := in.Presented[i+1]
		if certHashHex(child.Raw) == certHashHex(next.Raw) {
			continue
		}
		if certutil.IsSignatureSelfSigned(child) {
			orderEvidence = append(orderEvidence, fmt.Sprintf("self-signed certificate at position %d (%s) precedes position %d", i, child.Subject.String(), i+1))
			continue
		}
		if !certutil.VerifySignatureFrom(child, next) {
			if bytes.Equal(child.RawIssuer, next.RawSubject) {
				invalidSigEvidence = append(invalidSigEvidence, fmt.Sprintf("position %d (%s) claims issuer matching position %d (%s) but signature verification failed", i, child.Subject.String(), i+1, next.Subject.String()))
			} else {
				orderEvidence = append(orderEvidence, fmt.Sprintf("position %d (%s) is not signed by position %d (%s)", i, child.Subject.String(), i+1, next.Subject.String()))
			}
		}
	}
	if len(invalidSigEvidence) > 0 {
		findings = append(findings, model.Finding{
			ID:          "CERT_INVALID_SIGNATURE",
			Severity:    model.SeverityHigh,
			Status:      model.FindingConfirmed,
			Title:       "Invalid certificate signature in presented chain",
			Explanation: "A certificate in the presented chain failed cryptographic signature verification against the subsequent certificate matching its issuer.",
			Evidence:    invalidSigEvidence,
			Remediation: "Inspect and rebuild the server's certificate chain with valid, matching issuer certificates.",
			Scope:       "presented_chain",
		})
	}
	if len(orderEvidence) > 0 {
		findings = append(findings, model.Finding{
			ID:          "CERT_UNEXPECTED_ORDER",
			Severity:    model.SeverityLow,
			Status:      model.FindingConfirmed,
			Title:       "Presented certificate chain is not in standard TLS order",
			Explanation: "TLS requires the leaf certificate first followed by each directly certifying intermediate certificate. Out-of-order chains can break strict TLS clients.",
			Evidence:    orderEvidence,
			Remediation: "Reorder the server certificate bundle as: leaf certificate first, followed by intermediate CA certificate(s) in signing order.",
			Scope:       "presented_chain",
		})
	}

	// Missing intermediate / incomplete presented chain.
	if !report.Trust.PresentedChainOnlyTrusted && (report.Trust.MozillaTrusted || report.Trust.SystemTrusted) {
		var extEvidence []string
		for _, p := range report.ReconstructedPaths {
			if p.TrustedByMozilla || p.TrustedBySystem {
				for _, node := range p.Certificates {
					if !node.IsMissing && node.CertRecord != nil && !node.InPresentedChain && !(node.IsSelfSigned && node.IsCA) {
						extEvidence = append(extEvidence, fmt.Sprintf("missing intermediate: %s (source=%s)", certLabel(node.CertRecord), node.Source))
					}
				}
				break
			}
		}
		findings = append(findings, model.Finding{
			ID:          "CERT_MISSING_INTERMEDIATE",
			Severity:    model.SeverityHigh,
			Status:      model.FindingConfirmed,
			Title:       "Server omitted required intermediate certificate(s)",
			Explanation: "Trust validation failed using only the server-presented certificates, but succeeded after reconstructing missing intermediate certificate(s) from external CA bundles or AIA. Clients that do not perform AIA chasing or lack cached intermediates will fail to connect.",
			Evidence:    extEvidence,
			Remediation: "Configure the server to serve the full intermediate certificate chain alongside the leaf certificate.",
			Scope:       "presented_chain",
		})
	} else if !report.Trust.PresentedChainOnlyTrusted && isPresentedChainIncomplete(leafCert, in.Presented, report.ReconstructedPaths, idx) {
		evidence := []string{fmt.Sprintf("presented_cert_count=%d", len(in.Presented))}
		if len(report.ReconstructedPaths) > 0 && report.ReconstructedPaths[0].MissingIssuer != "" {
			evidence = append(evidence, fmt.Sprintf("missing_issuer=%s", report.ReconstructedPaths[0].MissingIssuer))
		}
		findings = append(findings, model.Finding{
			ID:          "CERT_INCOMPLETE_PRESENTED_CHAIN",
			Severity:    model.SeverityMedium,
			Status:      model.FindingConfirmed,
			Title:       "Presented certificate chain is incomplete",
			Explanation: "The presented certificate chain does not include all intermediate certificates needed to reach a root CA.",
			Evidence:    evidence,
			Remediation: "Ensure the server sends all intermediate CA certificates required to link the leaf certificate to its issuing root CA.",
			Scope:       "presented_chain",
		})
	}

	// Untrusted chain finding (only when at least one trust store was available).
	if (in.MozillaRoots != nil || in.SystemRoots != nil) && !report.Trust.MozillaTrusted && !report.Trust.SystemTrusted {
		isSelfSignedLeaf := certutil.IsSignatureSelfSigned(leafCert)
		hasCompletePrivatePath := false
		for _, p := range report.ReconstructedPaths {
			if p.Complete {
				hasCompletePrivatePath = true
				break
			}
		}

		var evidence []string
		if report.Trust.MozillaError != "" {
			evidence = append(evidence, fmt.Sprintf("mozilla=%s", report.Trust.MozillaError))
		}
		if report.Trust.SystemError != "" {
			evidence = append(evidence, fmt.Sprintf("system=%s", report.Trust.SystemError))
		}

		switch {
		case isSelfSignedLeaf:
			findings = append(findings, model.Finding{
				ID:          "CERT_UNTRUSTED_CHAIN",
				Severity:    model.SeverityMedium,
				Status:      model.FindingConfirmed,
				Title:       "Self-signed leaf certificate is not publicly trusted",
				Explanation: "The server presented a self-signed leaf certificate that is not trusted by the Mozilla or system root stores. This may be expected for internal, development, or private endpoints, but public clients will reject it.",
				Evidence:    evidence,
				Remediation: "For public services, deploy a certificate issued by a publicly trusted CA. For internal services, distribute the certificate or private CA root to clients.",
				Scope:       "both",
			})
		case hasCompletePrivatePath:
			findings = append(findings, model.Finding{
				ID:          "CERT_UNTRUSTED_CHAIN",
				Severity:    model.SeverityMedium,
				Status:      model.FindingConfirmed,
				Title:       "Certificate chain terminates at an unrecognized root CA",
				Explanation: "The certificate chain is cryptographically complete to a self-signed root, but that root is not trusted by the Mozilla or system root stores (or failed validation). This is common for private/enterprise CAs.",
				Evidence:    evidence,
				Remediation: "For public endpoints, use a publicly trusted CA. For private PKI, ensure clients trust the enterprise root CA.",
				Scope:       "both",
			})
		default:
			findings = append(findings, model.Finding{
				ID:          "CERT_UNTRUSTED_CHAIN",
				Severity:    model.SeverityHigh,
				Status:      model.FindingConfirmed,
				Title:       "Certificate chain is not trusted by Mozilla or system root stores",
				Explanation: "Neither the Mozilla root bundle nor the system trust store could validate a trusted path for the leaf certificate.",
				Evidence:    evidence,
				Remediation: "Deploy a valid certificate chain issued by a publicly trusted CA and ensure all required intermediates are served.",
				Scope:       "both",
			})
		}
	}

	return findings
}

// isPresentedChainIncomplete reports whether no complete chain can be formed
// from the server-presented certificates plus known trusted root anchors
// without requiring external intermediate certificates.
func isPresentedChainIncomplete(
	leaf *x509.Certificate,
	presented []*x509.Certificate,
	reconstructed []ReconstructedPath,
	idx *candidateIndex,
) bool {
	if certutil.IsSignatureSelfSigned(leaf) {
		return false
	}

	// Walk upward using only presented certs. If any certificate along the
	// presented chain is self-signed or directly signed by a known trusted root
	// anchor, the presented chain is complete without external intermediates.
	curr := leaf
	visited := map[string]bool{certHashHex(leaf.Raw): true}
	for {
		if isDirectlySignedByTrustedAnchor(curr, idx, visited) {
			return false
		}
		var next *x509.Certificate
		for _, cand := range presented {
			h := certHashHex(cand.Raw)
			if visited[h] {
				continue
			}
			if certutil.VerifySignatureFrom(curr, cand) {
				next = cand
				break
			}
		}
		if next == nil {
			break
		}
		visited[certHashHex(next.Raw)] = true
		curr = next
		if certutil.IsSignatureSelfSigned(curr) {
			return false
		}
	}

	// Only flag incomplete if NO complete reconstructed path can be formed from
	// the presented chain plus trusted root anchors (without external intermediates).
	for _, p := range reconstructed {
		if !p.Complete || p.UsesExternalCerts || len(p.Certificates) == 0 {
			continue
		}
		last := p.Certificates[len(p.Certificates)-1]
		if last.InPresentedChain || (last.CertRecord != nil && last.TrustedAnchor) || p.TrustedByMozilla || p.TrustedBySystem {
			return false
		}
	}
	return true
}

func isDirectlySignedByTrustedAnchor(cert *x509.Certificate, idx *candidateIndex, visited map[string]bool) bool {
	for _, iss := range idx.findValidIssuers(cert, visited) {
		if iss.trustedAnchor && certutil.IsSignatureSelfSigned(iss.cert) {
			return true
		}
	}
	return false
}

func certLabel(rec *certutil.CertRecord) string {
	if rec == nil {
		return "unknown"
	}
	if rec.SubjectCN != "" {
		return rec.SubjectCN
	}
	if rec.Subject != "" {
		return rec.Subject
	}
	return rec.SHA256Fingerprint
}

func certHashHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
