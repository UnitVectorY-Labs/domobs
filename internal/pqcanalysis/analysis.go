// Package pqcanalysis performs pure, offline post-quantum cryptography (PQC)
// and CNSA 2.0 readiness analysis over collected TLS and certificate observations.
package pqcanalysis

import (
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/certutil"
	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsprobe"
)

const (
	// Policy metadata constants for CNSA 2.0 technical assessment.
	CNSA2PolicySource     = "NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) FAQ v2.2"
	CNSA2PolicyVersion    = "v2.2"
	CNSA2PolicyDate       = "2026-10"
	CNSA2ProfileReference = "IETF draft-becker-cnsa2-tls-profile"
	CNSA2Disclaimer       = "This remote observation evaluates observable technical criteria only and does NOT constitute formal CNSA 2.0 compliance certification. CNSA 2.0 transition timelines vary by system category (for example, web browsers, web servers, and cloud services: support and prefer CNSA 2.0 algorithms by 2025, and use exclusively by 2033). Non-observable requirements such as FIPS-validated implementations, internal key management, and organizational policy controls cannot be verified remotely."

	handshakeSigLimitation = tlsprobe.HandshakeSignatureLimitation
)

// KeyEstablishmentAssessment summarizes TLS key exchange post-quantum readiness.
type KeyEstablishmentAssessment struct {
	Status                  string   `json:"status"`
	NegotiatedGroup         string   `json:"negotiated_group,omitempty"`
	NegotiatedCategory      string   `json:"negotiated_category,omitempty"`
	SupportedPurePQ         []string `json:"supported_pure_pq,omitempty"`
	SupportedHybridPQ       []string `json:"supported_hybrid_pq,omitempty"`
	SupportedExperimentalPQ []string `json:"supported_experimental_pq,omitempty"`
	SupportedClassical      []string `json:"supported_classical,omitempty"`
	Summary                 string   `json:"summary"`
}

// AuthenticationAssessment summarizes TLS server authentication post-quantum readiness.
type AuthenticationAssessment struct {
	HandshakeSignatureNote string `json:"handshake_signature_note"`
	LeafPublicKey          string `json:"leaf_public_key,omitempty"`
	LeafPublicKeyCategory  string `json:"leaf_public_key_category,omitempty"`
	LeafSignature          string `json:"leaf_signature,omitempty"`
	LeafSignatureCategory  string `json:"leaf_signature_category,omitempty"`
	QuantumResistantAuth   bool   `json:"quantum_resistant_auth"`
	Summary                string `json:"summary"`
}

// CertRolePQC describes the post-quantum and CNSA 2.0 status of a single certificate role.
type CertRolePQC struct {
	Subject            string `json:"subject,omitempty"`
	Algorithm          string `json:"algorithm"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	PostQuantum        bool   `json:"post_quantum"`
	CNSA2Approved      bool   `json:"cnsa2_approved"`
	Source             string `json:"source,omitempty"`
}

// CertChainPQCAssessment summarizes post-quantum readiness across the certificate chain.
type CertChainPQCAssessment struct {
	OverallStatus string        `json:"overall_status"`
	Leaf          CertRolePQC   `json:"leaf"`
	Intermediates []CertRolePQC `json:"intermediates,omitempty"`
	Roots         []CertRolePQC `json:"roots,omitempty"`
	Summary       string        `json:"summary"`
}

// CNSA2Criterion represents the evaluation of a single observable CNSA 2.0 criterion.
type CNSA2Criterion struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Requirement string                `json:"requirement"`
	Status      model.CriterionStatus `json:"status"`
	Observed    string                `json:"observed"`
	Explanation string                `json:"explanation"`
}

// CNSA2Assessment captures the observable CNSA 2.0 technical assessment.
type CNSA2Assessment struct {
	PolicySource     string           `json:"policy_source"`
	PolicyVersion    string           `json:"policy_version"`
	PolicyDate       string           `json:"policy_date"`
	ProfileReference string           `json:"profile_reference"`
	Disclaimer       string           `json:"disclaimer"`
	Assumptions      []string         `json:"assumptions,omitempty"`
	Criteria         []CNSA2Criterion `json:"criteria"`
}

// Report is the structured output of post-quantum and CNSA 2.0 readiness analysis.
type Report struct {
	model.ObservationMeta
	KeyEstablishment KeyEstablishmentAssessment `json:"key_establishment"`
	Authentication   AuthenticationAssessment   `json:"authentication"`
	CertificateChain CertChainPQCAssessment     `json:"certificate_chain"`
	CNSA2            CNSA2Assessment            `json:"cnsa2"`
	Findings         []model.Finding            `json:"findings"`
	Limitations      []string                   `json:"limitations,omitempty"`
	Errors           []string                   `json:"errors,omitempty"`
}

// Analyze evaluates TLS probe results and certificate analysis results offline
// (performing no network calls) to produce a post-quantum and CNSA 2.0 readiness report.
func Analyze(tlsRes *tlsprobe.Result, certRep *certanalysis.Report) *Report {
	report := &Report{
		ObservationMeta: model.ObservationMeta{
			ObservationType: "pqc",
		},
		Findings: make([]model.Finding, 0),
	}

	if tlsRes != nil {
		report.Target = tlsRes.Target
		report.ObservedAt = tlsRes.ObservedAt
	}
	if certRep != nil {
		if report.Target == nil {
			report.Target = certRep.Target
		}
		if report.ObservedAt.IsZero() {
			report.ObservedAt = certRep.ObservedAt
		}
	}
	if report.ObservedAt.IsZero() {
		report.ObservedAt = time.Now().UTC()
	}

	// Collect limitations and errors from upstream observations.
	limSet := make(map[string]struct{})
	addLimitation := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg == "" {
			return
		}
		if _, ok := limSet[msg]; ok {
			return
		}
		limSet[msg] = struct{}{}
		report.Limitations = append(report.Limitations, msg)
	}
	addLimitation(handshakeSigLimitation)
	if tlsRes != nil {
		for _, l := range tlsRes.Limitations {
			addLimitation(l)
		}
		report.Errors = append(report.Errors, tlsRes.Errors...)
	}
	if certRep != nil {
		for _, l := range certRep.Limitations {
			addLimitation(l)
		}
		report.Errors = append(report.Errors, certRep.Errors...)
	}

	// 1. Key establishment assessment.
	var inconclusiveProbes []string
	report.KeyEstablishment, inconclusiveProbes = assessKeyEstablishment(tlsRes)

	// 2. Certificate chain PQC assessment.
	var leafKeyPQ, leafKeyCNSA2, leafSigPQ, leafSigCNSA2 bool
	var leafObserved bool
	report.CertificateChain, leafKeyPQ, leafKeyCNSA2, leafSigPQ, leafSigCNSA2, leafObserved = assessCertChain(tlsRes, certRep)

	// 3. Authentication assessment.
	report.Authentication = assessAuthentication(tlsRes, certRep, leafKeyPQ, leafSigPQ, leafObserved)

	// 4. CNSA 2.0 observable technical assessment.
	var cnsa2Inconclusive []string
	report.CNSA2, cnsa2Inconclusive = assessCNSA2(tlsRes, &report.CertificateChain, leafKeyCNSA2, leafSigCNSA2, leafObserved)
	inconclusiveProbes = append(inconclusiveProbes, cnsa2Inconclusive...)

	// 5. Findings.
	report.Findings = buildFindings(report, inconclusiveProbes)

	return report
}

func assessKeyEstablishment(tlsRes *tlsprobe.Result) (KeyEstablishmentAssessment, []string) {
	ka := KeyEstablishmentAssessment{
		Status: "inconclusive",
	}
	if tlsRes == nil {
		ka.Summary = "TLS probe results were unavailable; key establishment could not be assessed."
		return ka, []string{"TLS probe results unavailable"}
	}

	if tlsRes.Negotiated != nil {
		ka.NegotiatedGroup = tlsRes.Negotiated.KeyExchange
		ka.NegotiatedCategory = tlsRes.Negotiated.KeyExchangeCategory
	}

	var inconclusive []string
	pqProbesTotal := 0
	pqProbesInconclusive := 0

	for _, g := range tlsRes.KeyExchangeGroups {
		if g.PostQuantum {
			pqProbesTotal++
		}
		switch g.Status {
		case model.ProbeSupported:
			switch g.Category {
			case cryptoalg.CategoryPurePQ:
				ka.SupportedPurePQ = append(ka.SupportedPurePQ, g.Name)
			case cryptoalg.CategoryHybridPQ:
				ka.SupportedHybridPQ = append(ka.SupportedHybridPQ, g.Name)
			case cryptoalg.CategoryExperimentalPQ:
				ka.SupportedExperimentalPQ = append(ka.SupportedExperimentalPQ, g.Name)
			case cryptoalg.CategoryClassical:
				ka.SupportedClassical = append(ka.SupportedClassical, g.Name)
			}
		case model.ProbeInconclusive:
			if g.PostQuantum {
				pqProbesInconclusive++
			}
			msg := fmt.Sprintf("key_exchange_group %s: inconclusive", g.Name)
			if g.Error != "" {
				msg = fmt.Sprintf("key_exchange_group %s: %s", g.Name, g.Error)
			}
			inconclusive = append(inconclusive, msg)
		}
	}

	switch {
	case len(ka.SupportedPurePQ) > 0:
		ka.Status = "pure_pq"
		ka.Summary = fmt.Sprintf(
			"Pure post-quantum key exchange is supported (%s).",
			strings.Join(ka.SupportedPurePQ, ", "),
		)
		if len(ka.SupportedHybridPQ) > 0 {
			ka.Summary += fmt.Sprintf(" Hybrid post-quantum group(s) also supported: %s.", strings.Join(ka.SupportedHybridPQ, ", "))
		}
	case len(ka.SupportedHybridPQ) > 0:
		ka.Status = "hybrid_pq"
		ka.Summary = fmt.Sprintf(
			"Hybrid post-quantum key exchange is supported (%s), providing harvest-now-decrypt-later protection for TLS key establishment.",
			strings.Join(ka.SupportedHybridPQ, ", "),
		)
	case len(ka.SupportedExperimentalPQ) > 0:
		ka.Status = "experimental_pq"
		ka.Summary = fmt.Sprintf(
			"Only experimental/draft post-quantum key exchange was observed (%s).",
			strings.Join(ka.SupportedExperimentalPQ, ", "),
		)
	case pqProbesTotal > 0 && pqProbesInconclusive == pqProbesTotal:
		ka.Status = "inconclusive"
		ka.Summary = "All post-quantum key exchange probes were inconclusive; key establishment post-quantum readiness could not be determined."
	case len(ka.SupportedClassical) > 0 || (tlsRes.Negotiated != nil && tlsRes.Negotiated.KeyExchange != ""):
		ka.Status = "classical_only"
		if len(ka.SupportedClassical) > 0 {
			ka.Summary = fmt.Sprintf(
				"Only classical key exchange groups were supported (%s); no post-quantum or hybrid key exchange was accepted.",
				strings.Join(ka.SupportedClassical, ", "),
			)
		} else {
			ka.Summary = fmt.Sprintf(
				"Only classical key exchange (%s) was observed; no post-quantum key exchange was accepted.",
				tlsRes.Negotiated.KeyExchange,
			)
		}
	default:
		ka.Status = "inconclusive"
		ka.Summary = "No key exchange groups were confirmed supported; key establishment could not be determined."
	}

	return ka, inconclusive
}

func assessCertChain(
	tlsRes *tlsprobe.Result,
	certRep *certanalysis.Report,
) (assessment CertChainPQCAssessment, leafKeyPQ, leafKeyCNSA2, leafSigPQ, leafSigCNSA2, leafObserved bool) {
	assessment.OverallStatus = "unable_to_determine"

	if certRep != nil && len(certRep.PresentedChain) > 0 {
		// Identify leaf certificate from presented chain (first non-CA, else index 0).
		leafRec := certRep.PresentedChain[0]
		for _, rec := range certRep.PresentedChain {
			if !(rec.BasicConstraintsValid && rec.IsCA) {
				leafRec = rec
				break
			}
		}

		leafObserved = true
		assessment.Leaf, leafKeyPQ, leafKeyCNSA2, leafSigPQ, leafSigCNSA2 = certRoleFromRecord(leafRec)

		// Collect unique intermediates and roots from primary reconstructed path
		// (if available) and presented chain.
		seen := map[string]bool{leafRec.SHA256Hex: true}
		addCA := func(rec *certutil.CertRecord) {
			if rec == nil || seen[rec.SHA256Hex] {
				return
			}
			seen[rec.SHA256Hex] = true
			rolePQC, _, _, _, _ := certRoleFromRecord(rec)
			if rec.IsSelfSigned && rec.IsCA {
				assessment.Roots = append(assessment.Roots, rolePQC)
			} else {
				assessment.Intermediates = append(assessment.Intermediates, rolePQC)
			}
		}

		if len(certRep.ReconstructedPaths) > 0 {
			for _, node := range certRep.ReconstructedPaths[0].Certificates {
				if node.IsMissing || node.CertRecord == nil {
					continue
				}
				addCA(node.CertRecord)
			}
		}
		for _, rec := range certRep.PresentedChain {
			addCA(rec)
		}
	} else if tlsRes != nil && len(tlsRes.CertificateAlgorithms) > 0 {
		// Fallback to TLS probe certificate summaries if certanalysis report is unavailable.
		for i, cs := range tlsRes.CertificateAlgorithms {
			rolePQC, kPQ, kCNSA2, sPQ, sCNSA2 := certRoleFromSummary(cs)
			if i == 0 || cs.Role == "leaf" {
				if !leafObserved {
					leafObserved = true
					assessment.Leaf = rolePQC
					leafKeyPQ, leafKeyCNSA2, leafSigPQ, leafSigCNSA2 = kPQ, kCNSA2, sPQ, sCNSA2
					continue
				}
			}
			if cs.Role == "root" {
				assessment.Roots = append(assessment.Roots, rolePQC)
			} else {
				assessment.Intermediates = append(assessment.Intermediates, rolePQC)
			}
		}
	}

	if !leafObserved {
		assessment.OverallStatus = "unable_to_determine"
		assessment.Summary = "No certificates were observed; certificate chain post-quantum readiness could not be determined."
		return assessment, false, false, false, false, false
	}

	allRoles := make([]CertRolePQC, 0, 1+len(assessment.Intermediates)+len(assessment.Roots))
	allRoles = append(allRoles, assessment.Leaf)
	allRoles = append(allRoles, assessment.Intermediates...)
	allRoles = append(allRoles, assessment.Roots...)

	pqCount := 0
	for _, r := range allRoles {
		if r.PostQuantum {
			pqCount++
		}
	}

	switch {
	case pqCount == len(allRoles):
		assessment.OverallStatus = "pure_pq"
		assessment.Summary = fmt.Sprintf(
			"All %d observed certificate(s) in the chain use post-quantum public keys and signatures.",
			len(allRoles),
		)
	case pqCount > 0 || leafKeyPQ || leafSigPQ:
		assessment.OverallStatus = "partial_pq"
		assessment.Summary = fmt.Sprintf(
			"%d of %d observed certificate(s) use post-quantum algorithms; remaining certificates use classical cryptography.",
			pqCount, len(allRoles),
		)
	default:
		assessment.OverallStatus = "classical_only"
		assessment.Summary = fmt.Sprintf(
			"All %d observed certificate(s) in the chain (leaf: %s signed with %s) use classical public-key cryptography.",
			len(allRoles), assessment.Leaf.Algorithm, assessment.Leaf.SignatureAlgorithm,
		)
	}

	return assessment, leafKeyPQ, leafKeyCNSA2, leafSigPQ, leafSigCNSA2, leafObserved
}

func assessAuthentication(
	tlsRes *tlsprobe.Result,
	certRep *certanalysis.Report,
	leafKeyPQ bool,
	leafSigPQ bool,
	leafObserved bool,
) AuthenticationAssessment {
	aa := AuthenticationAssessment{
		HandshakeSignatureNote: handshakeSigLimitation,
	}

	if certRep != nil && len(certRep.PresentedChain) > 0 {
		leafRec := certRep.PresentedChain[0]
		for _, rec := range certRep.PresentedChain {
			if !(rec.BasicConstraintsValid && rec.IsCA) {
				leafRec = rec
				break
			}
		}
		aa.LeafPublicKey = formatPubKeyDisplay(leafRec.PublicKeyAlgorithm, leafRec.PublicKeyParameters)
		aa.LeafPublicKeyCategory = leafRec.PublicKeyCategory
		aa.LeafSignature = leafRec.SignatureAlgorithm
		aa.LeafSignatureCategory = leafRec.SignatureCategory
	} else if tlsRes != nil && len(tlsRes.CertificateAlgorithms) > 0 {
		leaf := tlsRes.CertificateAlgorithms[0]
		aa.LeafPublicKey = formatPubKeyDisplay(leaf.PublicKeyAlgorithm, leaf.PublicKeyParameters)
		aa.LeafPublicKeyCategory = leaf.PublicKeyCategory
		aa.LeafSignature = leaf.SignatureAlgorithm
		aa.LeafSignatureCategory = leaf.SignatureCategory
	}

	if !leafObserved {
		aa.Summary = "No leaf certificate was observed; server authentication post-quantum readiness could not be determined."
		return aa
	}

	aa.QuantumResistantAuth = leafKeyPQ && leafSigPQ
	if aa.QuantumResistantAuth {
		aa.Summary = fmt.Sprintf(
			"Leaf certificate uses post-quantum authentication (%s public key, %s signature).",
			aa.LeafPublicKey, aa.LeafSignature,
		)
	} else if leafKeyPQ || leafSigPQ {
		aa.Summary = fmt.Sprintf(
			"Leaf certificate uses mixed classical and post-quantum authentication (%s public key, %s signature); full quantum-resistant authentication is not yet achieved.",
			aa.LeafPublicKey, aa.LeafSignature,
		)
	} else {
		aa.Summary = fmt.Sprintf(
			"Leaf certificate authentication is classical (%s public key, %s signature), which is not quantum-resistant.",
			aa.LeafPublicKey, aa.LeafSignature,
		)
	}

	return aa
}

func assessCNSA2(
	tlsRes *tlsprobe.Result,
	chain *CertChainPQCAssessment,
	leafKeyCNSA2 bool,
	leafSigCNSA2 bool,
	leafObserved bool,
) (CNSA2Assessment, []string) {
	assessment := CNSA2Assessment{
		PolicySource:     CNSA2PolicySource,
		PolicyVersion:    CNSA2PolicyVersion,
		PolicyDate:       CNSA2PolicyDate,
		ProfileReference: CNSA2ProfileReference,
		Disclaimer:       CNSA2Disclaimer,
		Assumptions: []string{
			"Evaluated strictly against remotely observable TLS handshake parameters and X.509 certificate metadata.",
			"Hybrid ML-KEM-768 key exchange groups (e.g., X25519MLKEM768) do not satisfy strict CNSA 2.0 Category 5 (ML-KEM-1024) requirements.",
			"TLS 1.3 CertificateVerify handshake signature scheme is inferred from the observed leaf certificate public key algorithm because Go crypto/tls does not expose it independently.",
		},
		Criteria: make([]CNSA2Criterion, 0, 5),
	}

	var inconclusive []string

	// Criterion 1: TLS 1.3 (RFC 8446).
	c1 := evaluateCNSA2TLSVersion(tlsRes)
	if c1.Status == model.CriterionUnableToDetermine {
		inconclusive = append(inconclusive, "cnsa2_tls_version: "+c1.Observed)
	}
	assessment.Criteria = append(assessment.Criteria, c1)

	// Criterion 2: TLS_AES_256_GCM_SHA384.
	c2 := evaluateCNSA2SymmetricCipher(tlsRes)
	if c2.Status == model.CriterionUnableToDetermine {
		inconclusive = append(inconclusive, "cnsa2_symmetric_cipher: "+c2.Observed)
	}
	assessment.Criteria = append(assessment.Criteria, c2)

	// Criterion 3: ML-KEM-1024 (FIPS 203 Category 5).
	c3 := evaluateCNSA2KeyExchange(tlsRes)
	if c3.Status == model.CriterionUnableToDetermine {
		inconclusive = append(inconclusive, "cnsa2_key_exchange: "+c3.Observed)
	}
	assessment.Criteria = append(assessment.Criteria, c3)

	// Criterion 4: Leaf certificate key & signature using ML-DSA-87 (FIPS 204 Category 5).
	c4 := evaluateCNSA2LeafSignature(chain, leafKeyCNSA2, leafSigCNSA2, leafObserved)
	assessment.Criteria = append(assessment.Criteria, c4)

	// Criterion 5: Intermediate and root CA certificates using ML-DSA-87.
	c5 := evaluateCNSA2ChainSignatures(chain)
	assessment.Criteria = append(assessment.Criteria, c5)

	return assessment, inconclusive
}

func evaluateCNSA2TLSVersion(tlsRes *tlsprobe.Result) CNSA2Criterion {
	c := CNSA2Criterion{
		ID:          "cnsa2_tls_version",
		Name:        "Protocol",
		Requirement: "TLS 1.3",
	}
	if tlsRes == nil || len(tlsRes.Versions) == 0 {
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "no version probes available"
		c.Explanation = "TLS protocol version support could not be determined."
		return c
	}

	var tls13Status model.ProbeStatus
	var supportedVersions []string
	var legacySupported []string
	var legacyInconclusive []string

	for _, v := range tlsRes.Versions {
		if v.VersionID == tls.VersionTLS13 {
			tls13Status = v.Status
		}
		switch v.Status {
		case model.ProbeSupported:
			supportedVersions = append(supportedVersions, v.Version)
			if v.VersionID != tls.VersionTLS13 {
				legacySupported = append(legacySupported, v.Version)
			}
		case model.ProbeInconclusive:
			if v.VersionID != tls.VersionTLS13 {
				legacyInconclusive = append(legacyInconclusive, v.Version)
			}
		}
	}

	if len(supportedVersions) > 0 {
		c.Observed = strings.Join(supportedVersions, ", ")
	} else {
		c.Observed = "none confirmed"
	}

	switch tls13Status {
	case model.ProbeSupported:
		if len(legacySupported) == 0 && len(legacyInconclusive) == 0 {
			c.Status = model.CriterionMeets
			c.Explanation = "TLS 1.3 is supported and no legacy protocol versions (TLS 1.2 or earlier) were accepted."
		} else if len(legacySupported) > 0 {
			c.Status = model.CriterionPartiallyMeets
			c.Explanation = fmt.Sprintf(
				"TLS 1.3 is supported, but legacy protocol version(s) (%s) are also accepted. Exclusive CNSA 2.0 operation requires disabling TLS 1.2 and earlier.",
				strings.Join(legacySupported, ", "),
			)
		} else {
			c.Status = model.CriterionPartiallyMeets
			c.Explanation = fmt.Sprintf(
				"TLS 1.3 is supported, but probe(s) for legacy version(s) (%s) were inconclusive.",
				strings.Join(legacyInconclusive, ", "),
			)
		}
	case model.ProbeUnsupported:
		c.Status = model.CriterionDoesNotMeet
		c.Explanation = "TLS 1.3 is not supported by this endpoint. CNSA 2.0 requires TLS 1.3."
	default:
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "TLS 1.3 probe inconclusive"
		c.Explanation = "The TLS 1.3 capability probe was inconclusive."
	}

	return c
}

func evaluateCNSA2SymmetricCipher(tlsRes *tlsprobe.Result) CNSA2Criterion {
	c := CNSA2Criterion{
		ID:          "cnsa2_symmetric_cipher",
		Name:        "Symmetric Cipher",
		Requirement: "TLS_AES_256_GCM_SHA384",
	}
	if tlsRes == nil {
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "no TLS probe results"
		c.Explanation = "TLS 1.3 cipher suite support could not be determined."
		return c
	}

	// Check if TLS 1.3 itself is unsupported.
	for _, v := range tlsRes.Versions {
		if v.VersionID == tls.VersionTLS13 && v.Status == model.ProbeUnsupported {
			c.Status = model.CriterionDoesNotMeet
			c.Observed = "TLS 1.3 not supported"
			c.Explanation = "TLS_AES_256_GCM_SHA384 requires TLS 1.3, which is not supported by this endpoint."
			return c
		}
	}

	var aes256Status model.ProbeStatus
	var supportedTLS13 []string
	var otherTLS13Supported []string
	var otherTLS13Inconclusive []string

	for _, cs := range tlsRes.CipherSuites {
		if cs.TLSVersion != "TLS 1.3" {
			continue
		}
		if cs.ID == tls.TLS_AES_256_GCM_SHA384 {
			aes256Status = cs.Status
		}
		switch cs.Status {
		case model.ProbeSupported:
			supportedTLS13 = append(supportedTLS13, cs.Name)
			if cs.ID != tls.TLS_AES_256_GCM_SHA384 {
				otherTLS13Supported = append(otherTLS13Supported, cs.Name)
			}
		case model.ProbeInconclusive:
			if cs.ID != tls.TLS_AES_256_GCM_SHA384 {
				otherTLS13Inconclusive = append(otherTLS13Inconclusive, cs.Name)
			}
		}
	}

	switch {
	case aes256Status == model.ProbeSupported && len(otherTLS13Supported) == 0:
		c.Observed = "TLS_AES_256_GCM_SHA384"
	case aes256Status == model.ProbeSupported:
		c.Observed = fmt.Sprintf("TLS_AES_256_GCM_SHA384 (+%d other)", len(otherTLS13Supported))
	case len(supportedTLS13) > 0:
		c.Observed = formatConciseList(supportedTLS13, ", ", 46)
	default:
		c.Observed = "none confirmed"
	}

	switch aes256Status {
	case model.ProbeSupported:
		if len(otherTLS13Supported) == 0 && len(otherTLS13Inconclusive) == 0 {
			c.Status = model.CriterionMeets
			c.Explanation = "TLS_AES_256_GCM_SHA384 is supported and no non-AES-256 TLS 1.3 cipher suites were accepted."
		} else if len(otherTLS13Supported) > 0 {
			c.Status = model.CriterionPartiallyMeets
			c.Explanation = fmt.Sprintf(
				"TLS_AES_256_GCM_SHA384 is supported alongside non-CNSA-2.0 TLS 1.3 suite(s) (%s).",
				strings.Join(otherTLS13Supported, ", "),
			)
		} else {
			c.Status = model.CriterionPartiallyMeets
			c.Explanation = fmt.Sprintf(
				"TLS_AES_256_GCM_SHA384 is supported, though probe(s) for other TLS 1.3 suite(s) (%s) were inconclusive.",
				strings.Join(otherTLS13Inconclusive, ", "),
			)
		}
	case model.ProbeUnsupported:
		c.Status = model.CriterionDoesNotMeet
		c.Explanation = "TLS_AES_256_GCM_SHA384 was rejected by the endpoint. CNSA 2.0 requires AES-256 with SHA-384."
	default:
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "TLS_AES_256_GCM_SHA384 probe inconclusive"
		c.Explanation = "Support for TLS_AES_256_GCM_SHA384 could not be conclusively determined."
	}

	return c
}

func evaluateCNSA2KeyExchange(tlsRes *tlsprobe.Result) CNSA2Criterion {
	c := CNSA2Criterion{
		ID:          "cnsa2_key_exchange",
		Name:        "Key Exchange",
		Requirement: "ML-KEM-1024",
	}
	if tlsRes == nil || len(tlsRes.KeyExchangeGroups) == 0 {
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "no key exchange group probes available"
		c.Explanation = "Key exchange group support could not be determined."
		return c
	}

	var mlkem1024Status model.ProbeStatus
	var supportedAll []string
	var otherSupported []string
	var hybridSupported []string

	for _, g := range tlsRes.KeyExchangeGroups {
		if g.ID == uint16(tls.MLKEM1024) {
			mlkem1024Status = g.Status
		}
		if g.Status == model.ProbeSupported {
			supportedAll = append(supportedAll, g.Name)
			if g.ID != uint16(tls.MLKEM1024) {
				otherSupported = append(otherSupported, g.Name)
			}
			if g.Category == cryptoalg.CategoryHybridPQ || g.Category == cryptoalg.CategoryExperimentalPQ {
				hybridSupported = append(hybridSupported, g.Name)
			}
		}
	}

	switch {
	case mlkem1024Status == model.ProbeSupported && len(otherSupported) == 0:
		c.Observed = "ML-KEM-1024"
	case mlkem1024Status == model.ProbeSupported:
		c.Observed = fmt.Sprintf("ML-KEM-1024 (+%d other)", len(otherSupported))
	case len(supportedAll) > 0:
		c.Observed = formatConciseList(supportedAll, ", ", 46)
	default:
		c.Observed = "none confirmed"
	}

	switch mlkem1024Status {
	case model.ProbeSupported:
		if len(otherSupported) == 0 {
			c.Status = model.CriterionMeets
			c.Explanation = "ML-KEM-1024 is supported exclusively."
		} else {
			c.Status = model.CriterionPartiallyMeets
			c.Explanation = fmt.Sprintf(
				"ML-KEM-1024 is supported alongside non-CNSA-2.0 key exchange group(s) (%s).",
				strings.Join(otherSupported, ", "),
			)
		}
	case model.ProbeUnsupported:
		c.Status = model.CriterionDoesNotMeet
		if len(hybridSupported) > 0 {
			c.Explanation = fmt.Sprintf(
				"ML-KEM-1024 is not supported. Although hybrid post-quantum group(s) (%s) are supported, X25519MLKEM768 / ML-KEM-768 hybrids and non-pure-Category-5 groups do NOT satisfy strict CNSA 2.0 Category 5 (ML-KEM-1024) requirements.",
				strings.Join(hybridSupported, ", "),
			)
		} else {
			c.Explanation = "ML-KEM-1024 is not supported; only classical key exchange was observed. Note that X25519MLKEM768 / ML-KEM-768 hybrids also do not satisfy strict CNSA 2.0 Category 5 requirements."
		}
	default:
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "ML-KEM-1024 probe inconclusive"
		c.Explanation = "The ML-KEM-1024 key exchange probe was inconclusive."
	}

	return c
}

func evaluateCNSA2LeafSignature(
	chain *CertChainPQCAssessment,
	leafKeyCNSA2 bool,
	leafSigCNSA2 bool,
	leafObserved bool,
) CNSA2Criterion {
	c := CNSA2Criterion{
		ID:          "cnsa2_leaf_signature",
		Name:        "Leaf Certificate",
		Requirement: "ML-DSA-87",
	}
	if !leafObserved || chain == nil {
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "no leaf certificate observed"
		c.Explanation = "No leaf certificate was observed to evaluate against CNSA 2.0."
		return c
	}

	c.Observed = fmt.Sprintf("%s / %s", chain.Leaf.Algorithm, chain.Leaf.SignatureAlgorithm)
	switch {
	case leafKeyCNSA2 && leafSigCNSA2:
		c.Status = model.CriterionMeets
		c.Explanation = "Leaf certificate public key and signature both use CNSA 2.0 approved ML-DSA-87."
	case leafKeyCNSA2 || leafSigCNSA2:
		c.Status = model.CriterionPartiallyMeets
		c.Explanation = "Only one of the leaf certificate's public key or signature uses ML-DSA-87; CNSA 2.0 requires ML-DSA-87 for both."
	default:
		c.Status = model.CriterionDoesNotMeet
		c.Explanation = fmt.Sprintf(
			"Leaf certificate uses %s public key and %s signature rather than ML-DSA-87.",
			chain.Leaf.Algorithm, chain.Leaf.SignatureAlgorithm,
		)
	}
	return c
}

func evaluateCNSA2ChainSignatures(chain *CertChainPQCAssessment) CNSA2Criterion {
	c := CNSA2Criterion{
		ID:          "cnsa2_chain_signatures",
		Name:        "CA Chain",
		Requirement: "ML-DSA-87",
	}
	if chain == nil || (len(chain.Intermediates) == 0 && len(chain.Roots) == 0) {
		c.Status = model.CriterionUnableToDetermine
		c.Observed = "no CA certificates observed"
		c.Explanation = "No intermediate or root CA certificates were observed in the presented or reconstructed chain."
		return c
	}

	cas := make([]CertRolePQC, 0, len(chain.Intermediates)+len(chain.Roots))
	cas = append(cas, chain.Intermediates...)
	cas = append(cas, chain.Roots...)

	approvedCount := 0
	var desc []string
	for _, ca := range cas {
		if ca.CNSA2Approved {
			approvedCount++
		}
		desc = append(desc, fmt.Sprintf("%s/%s", ca.Algorithm, ca.SignatureAlgorithm))
	}
	c.Observed = formatConciseList(desc, "; ", 46)

	switch {
	case approvedCount == len(cas):
		c.Status = model.CriterionMeets
		c.Explanation = fmt.Sprintf("All %d observed CA certificate(s) use ML-DSA-87.", len(cas))
	case approvedCount > 0:
		c.Status = model.CriterionPartiallyMeets
		c.Explanation = fmt.Sprintf("%d of %d observed CA certificate(s) use ML-DSA-87; remaining CA certificates use non-CNSA-2.0 algorithms.", approvedCount, len(cas))
	default:
		c.Status = model.CriterionDoesNotMeet
		c.Explanation = fmt.Sprintf("None of the %d observed CA certificate(s) use ML-DSA-87.", len(cas))
	}
	return c
}

func buildFindings(report *Report, inconclusiveProbes []string) []model.Finding {
	findings := make([]model.Finding, 0)

	// 1. Key exchange findings.
	switch report.KeyEstablishment.Status {
	case "hybrid_pq":
		if !report.Authentication.QuantumResistantAuth {
			findings = append(findings, model.Finding{
				ID:          "PQC_HYBRID_KEX_ONLY",
				Severity:    model.SeverityInfo,
				Status:      model.FindingConfirmed,
				Title:       "Hybrid post-quantum key exchange supported, but authentication remains classical",
				Explanation: "The endpoint supports hybrid post-quantum TLS 1.3 key exchange, which protects session confidentiality against harvest-now-decrypt-later attacks. However, hybrid key exchange alone does NOT make the endpoint completely quantum-safe because server authentication and the X.509 certificate chain still rely on classical cryptography.",
				Evidence: append(
					[]string{"hybrid_pq_groups=" + strings.Join(report.KeyEstablishment.SupportedHybridPQ, ", ")},
					fmt.Sprintf("leaf_auth=%s / %s", report.Authentication.LeafPublicKey, report.Authentication.LeafSignature),
				),
				Remediation: "Monitor ecosystem and CA readiness for post-quantum certificates (ML-DSA) and transition authentication once supported by public trust stores and clients.",
				Scope:       "pqc",
			})
		}
	case "classical_only":
		var ev []string
		if len(report.KeyEstablishment.SupportedClassical) > 0 {
			ev = append(ev, "classical_groups="+strings.Join(report.KeyEstablishment.SupportedClassical, ", "))
		}
		if report.KeyEstablishment.NegotiatedGroup != "" {
			ev = append(ev, "negotiated_group="+report.KeyEstablishment.NegotiatedGroup)
		}
		findings = append(findings, model.Finding{
			ID:          "PQC_NO_PQ_KEX",
			Severity:    model.SeverityMedium,
			Status:      model.FindingConfirmed,
			Title:       "No post-quantum TLS key exchange supported",
			Explanation: "Only classical key exchange groups were accepted by this endpoint. Recorded TLS sessions remain vulnerable to harvest-now-decrypt-later attacks by a future cryptographically relevant quantum computer.",
			Evidence:    ev,
			Remediation: "Enable TLS 1.3 hybrid post-quantum key exchange (such as X25519MLKEM768) on the TLS termination layer.",
			Scope:       "pqc",
		})
	}

	// 2. Certificate chain PQC finding.
	if report.CertificateChain.OverallStatus == "classical_only" {
		ev := []string{
			fmt.Sprintf("leaf_key=%s", report.CertificateChain.Leaf.Algorithm),
			fmt.Sprintf("leaf_sig=%s", report.CertificateChain.Leaf.SignatureAlgorithm),
		}
		findings = append(findings, model.Finding{
			ID:          "PQC_CLASSICAL_CERT_CHAIN",
			Severity:    model.SeverityInfo,
			Status:      model.FindingConfirmed,
			Title:       "Certificate chain uses classical cryptography",
			Explanation: "All observed certificates in the chain (leaf, intermediates, and roots) use classical public-key and signature algorithms. Note that public WebPKI post-quantum certificate issuance is still emerging.",
			Evidence:    ev,
			Remediation: "Track CA/Browser Forum and trust store adoption of ML-DSA certificates and plan PKI migration accordingly.",
			Scope:       "pqc",
		})
	}

	// 3. CNSA 2.0 gap finding.
	var cnsa2Gaps []string
	hasDoesNotMeet := false
	for _, crit := range report.CNSA2.Criteria {
		if crit.Status == model.CriterionDoesNotMeet || crit.Status == model.CriterionPartiallyMeets {
			cnsa2Gaps = append(cnsa2Gaps, fmt.Sprintf("%s=%s (%s)", crit.ID, crit.Status, crit.Observed))
			if crit.Status == model.CriterionDoesNotMeet {
				hasDoesNotMeet = true
			}
		}
	}
	if len(cnsa2Gaps) > 0 {
		sev := model.SeverityInfo
		if hasDoesNotMeet {
			sev = model.SeverityLow
		}
		findings = append(findings, model.Finding{
			ID:          "PQC_CNSA2_GAP",
			Severity:    sev,
			Status:      model.FindingConfirmed,
			Title:       "Gaps observed against strict CNSA 2.0 technical criteria",
			Explanation: "One or more remotely observable TLS or X.509 certificate criteria do not fully meet strict NSA CNSA 2.0 requirements (TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024, ML-DSA-87). This reflects an observable technical baseline rather than formal compliance certification.",
			Evidence:    cnsa2Gaps,
			Remediation: "If CNSA 2.0 alignment is required for this system, plan migration toward TLS 1.3-only operation with TLS_AES_256_GCM_SHA384, ML-KEM-1024, and ML-DSA-87 certificates according to applicable transition timelines.",
			Scope:       "pqc",
		})
	}

	// 4. Inconclusive probes finding.
	if len(inconclusiveProbes) > 0 {
		findings = append(findings, model.Finding{
			ID:          "PQC_INCONCLUSIVE_PROBES",
			Severity:    model.SeverityInfo,
			Status:      model.FindingInconclusive,
			Title:       "One or more probes affecting PQC assessment were inconclusive",
			Explanation: "Some underlying TLS capability probes were inconclusive, so parts of the post-quantum or CNSA 2.0 assessment could not be definitively determined.",
			Evidence:    inconclusiveProbes,
			Remediation: "Re-run with a higher timeout or verify network connectivity and rate-limiting behavior.",
			Scope:       "pqc",
		})
	}

	return findings
}

func certRoleFromRecord(rec *certutil.CertRecord) (role CertRolePQC, keyPQ, keyCNSA2, sigPQ, sigCNSA2 bool) {
	if rec == nil {
		return CertRolePQC{Algorithm: "Unknown", SignatureAlgorithm: "Unknown"}, false, false, false, false
	}

	if rec.Cert != nil {
		pubInfo := cryptoalg.ClassifyPublicKey(rec.Cert)
		sigInfo := cryptoalg.ClassifySignatureAlgorithm(rec.Cert)
		keyPQ = pubInfo.PostQuantum
		keyCNSA2 = pubInfo.CNSA2Approved
		sigPQ = sigInfo.PostQuantum
		sigCNSA2 = sigInfo.CNSA2Approved
	} else {
		keyPQ = isPQCategory(rec.PublicKeyCategory)
		sigPQ = isPQCategory(rec.SignatureCategory)
		keyCNSA2 = strings.EqualFold(rec.PublicKeyParameters, "ML-DSA-87") || strings.EqualFold(rec.PublicKeyAlgorithm, "ML-DSA-87")
		sigCNSA2 = strings.EqualFold(rec.SignatureAlgorithm, "ML-DSA-87")
	}

	role = CertRolePQC{
		Subject:            rec.Subject,
		Algorithm:          formatPubKeyDisplay(rec.PublicKeyAlgorithm, rec.PublicKeyParameters),
		SignatureAlgorithm: rec.SignatureAlgorithm,
		PostQuantum:        keyPQ && sigPQ,
		CNSA2Approved:      keyCNSA2 && sigCNSA2,
		Source:             rec.Source,
	}
	return role, keyPQ, keyCNSA2, sigPQ, sigCNSA2
}

func certRoleFromSummary(cs tlsprobe.CertSigSummary) (role CertRolePQC, keyPQ, keyCNSA2, sigPQ, sigCNSA2 bool) {
	keyPQ = isPQCategory(cs.PublicKeyCategory)
	sigPQ = isPQCategory(cs.SignatureCategory)
	keyCNSA2 = strings.EqualFold(cs.PublicKeyParameters, "ML-DSA-87") || strings.EqualFold(cs.PublicKeyAlgorithm, "ML-DSA-87")
	sigCNSA2 = strings.EqualFold(cs.SignatureAlgorithm, "ML-DSA-87")

	role = CertRolePQC{
		Subject:            cs.Subject,
		Algorithm:          formatPubKeyDisplay(cs.PublicKeyAlgorithm, cs.PublicKeyParameters),
		SignatureAlgorithm: cs.SignatureAlgorithm,
		PostQuantum:        keyPQ && sigPQ,
		CNSA2Approved:      keyCNSA2 && sigCNSA2,
		Source:             "server-presented",
	}
	return role, keyPQ, keyCNSA2, sigPQ, sigCNSA2
}

func isPQCategory(cat string) bool {
	return cat == cryptoalg.CategoryPurePQ || cat == cryptoalg.CategoryHybridPQ || cat == cryptoalg.CategoryExperimentalPQ
}

func formatPubKeyDisplay(alg, params string) string {
	if alg == "" {
		return "Unknown"
	}
	if params != "" && params != alg {
		return fmt.Sprintf("%s (%s)", alg, params)
	}
	return alg
}

func formatConciseList(items []string, sep string, maxLen int) string {
	if len(items) == 0 {
		return ""
	}
	full := strings.Join(items, sep)
	if len(full) <= maxLen || len(items) == 1 {
		return full
	}
	var kept []string
	for i, item := range items {
		candidate := append(kept, item)
		rem := len(items) - (i + 1)
		s := strings.Join(candidate, sep)
		if rem > 0 {
			s += fmt.Sprintf(" (+%d more)", rem)
		}
		if len(s) > maxLen && len(kept) > 0 {
			return fmt.Sprintf("%s (+%d more)", strings.Join(kept, sep), len(items)-len(kept))
		}
		kept = candidate
	}
	return strings.Join(kept, sep)
}
