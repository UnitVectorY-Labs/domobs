// Package output formats domobs observation reports as structured JSON
// or clean, scannable plain-text Unix output.
package output

import (
	"encoding/json"
	"io"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/certutil"
	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"github.com/UnitVectorY-Labs/domobs/internal/pqcanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsanalysis"
)

// WriteJSON encodes v as 2-space indented JSON with a trailing newline.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

type jsonTarget struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Address string `json:"address"`
	PeerIP  string `json:"peer_ip,omitempty"`
	ALPN    string `json:"alpn,omitempty"`
}

func buildJSONTarget(t *target.Target, peerIP, alpn string) *jsonTarget {
	if t == nil {
		return nil
	}
	host := t.Host
	if host == "" {
		host = t.ASCIIHost
	}
	return &jsonTarget{
		Host:    host,
		Port:    t.Port,
		Address: t.Address,
		PeerIP:  peerIP,
		ALPN:    alpn,
	}
}

type jsonFinding struct {
	ID          string         `json:"id"`
	Severity    model.Severity `json:"severity"`
	Scope       string         `json:"scope,omitempty"`
	Title       string         `json:"title"`
	Detail      string         `json:"detail"`
	Remediation string         `json:"remediation,omitempty"`
}

func buildJSONFindings(findings []model.Finding) []jsonFinding {
	out := make([]jsonFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, jsonFinding{
			ID:          f.ID,
			Severity:    f.Severity,
			Scope:       f.Scope,
			Title:       f.Title,
			Detail:      f.Explanation,
			Remediation: f.Remediation,
		})
	}
	return out
}

// --- TLS JSON DTO ---

type tlsJSONReport struct {
	Type         string             `json:"type"`
	ObservedAt   time.Time          `json:"observed_at"`
	Target       *jsonTarget        `json:"target,omitempty"`
	Negotiated   *tlsJSONNegotiated `json:"negotiated,omitempty"`
	Protocols    []tlsJSONProtocol  `json:"protocols"`
	KeyExchange  []tlsJSONGroup     `json:"key_exchange"`
	CipherSuites []tlsJSONCipher    `json:"cipher_suites"`
	Findings     []jsonFinding      `json:"findings"`
	Errors       []string           `json:"errors,omitempty"`
}

type tlsJSONNegotiated struct {
	Protocol          string `json:"protocol"`
	CipherSuite       string `json:"cipher_suite"`
	KeyExchange       string `json:"key_exchange"`
	KeyExchangeClass  string `json:"key_exchange_class,omitempty"`
	HelloRetryRequest bool   `json:"hello_retry_request,omitempty"`
}

type tlsJSONProtocol struct {
	Version    string            `json:"version"`
	Status     model.ProbeStatus `json:"status"`
	Default    bool              `json:"default,omitempty"`
	Deprecated bool              `json:"deprecated,omitempty"`
	Insecure   bool              `json:"insecure,omitempty"`
}

type tlsJSONGroup struct {
	Group             string            `json:"group"`
	Class             string            `json:"class"`
	PostQuantum       bool              `json:"post_quantum,omitempty"`
	CNSA2Approved     bool              `json:"cnsa2_approved,omitempty"`
	Status            model.ProbeStatus `json:"status"`
	Default           bool              `json:"default,omitempty"`
	HelloRetryRequest bool              `json:"hello_retry_request,omitempty"`
}

type tlsJSONCipher struct {
	Protocol       string            `json:"protocol"`
	Name           string            `json:"name"`
	Status         model.ProbeStatus `json:"status"`
	Default        bool              `json:"default,omitempty"`
	AEAD           bool              `json:"aead,omitempty"`
	ForwardSecrecy bool              `json:"forward_secrecy,omitempty"`
	CNSA2Approved  bool              `json:"cnsa2_approved,omitempty"`
	Weak           bool              `json:"weak,omitempty"`
	Insecure       bool              `json:"insecure,omitempty"`
}

// WriteTLSJSON writes a streamlined, machine-parsable TLS scan JSON document to w.
func WriteTLSJSON(w io.Writer, r *tlsanalysis.Report) error {
	if r == nil {
		return WriteJSON(w, nil)
	}
	var peerIP, alpn string
	var neg *tlsJSONNegotiated
	if r.Negotiated != nil {
		peerIP = r.Negotiated.PeerIP
		alpn = r.Negotiated.ALPN
		neg = &tlsJSONNegotiated{
			Protocol:          r.Negotiated.Version,
			CipherSuite:       r.Negotiated.CipherSuite,
			KeyExchange:       r.Negotiated.KeyExchange,
			KeyExchangeClass:  r.Negotiated.KeyExchangeCategory,
			HelloRetryRequest: r.Negotiated.HelloRetryRequest,
		}
	}

	protocols := make([]tlsJSONProtocol, 0, len(r.Versions))
	for _, v := range r.Versions {
		protocols = append(protocols, tlsJSONProtocol{
			Version:    v.Version,
			Status:     v.Status,
			Default:    v.Negotiated,
			Deprecated: v.Deprecated,
			Insecure:   v.Insecure,
		})
	}

	groups := make([]tlsJSONGroup, 0, len(r.KeyExchangeGroups))
	for _, g := range r.KeyExchangeGroups {
		groups = append(groups, tlsJSONGroup{
			Group:             g.Name,
			Class:             g.Category,
			PostQuantum:       g.PostQuantum,
			CNSA2Approved:     g.CNSA2Approved,
			Status:            g.Status,
			Default:           g.Negotiated,
			HelloRetryRequest: g.HelloRetryRequest,
		})
	}

	ciphers := make([]tlsJSONCipher, 0)
	for _, c := range r.CipherSuites {
		if c.Status != model.ProbeSupported && c.Status != model.ProbeInconclusive {
			continue
		}
		ciphers = append(ciphers, tlsJSONCipher{
			Protocol:       c.TLSVersion,
			Name:           c.Name,
			Status:         c.Status,
			Default:        c.Negotiated,
			AEAD:           c.AEAD,
			ForwardSecrecy: c.ForwardSecrecy,
			CNSA2Approved:  c.CNSA2Approved,
			Weak:           c.Weak,
			Insecure:       c.Insecure,
		})
	}

	dto := tlsJSONReport{
		Type:         "tls",
		ObservedAt:   r.ObservedAt,
		Target:       buildJSONTarget(r.Target, peerIP, alpn),
		Negotiated:   neg,
		Protocols:    protocols,
		KeyExchange:  groups,
		CipherSuites: ciphers,
		Findings:     buildJSONFindings(r.Findings),
		Errors:       r.Errors,
	}
	return WriteJSON(w, dto)
}

// --- Cert JSON DTO ---

type certJSONReport struct {
	Type               string         `json:"type"`
	ObservedAt         time.Time      `json:"observed_at"`
	Target             *jsonTarget    `json:"target,omitempty"`
	Trust              certJSONTrust  `json:"trust"`
	PresentedChain     []certJSONCert `json:"presented_chain"`
	ReconstructedPaths []certJSONPath `json:"reconstructed_paths"`
	Findings           []jsonFinding  `json:"findings"`
	Errors             []string       `json:"errors,omitempty"`
}

type certJSONTrust struct {
	Valid                 bool   `json:"valid"`
	HostnameValid         bool   `json:"hostname_valid"`
	HostnameError         string `json:"hostname_error,omitempty"`
	MozillaTrusted        bool   `json:"mozilla_trusted"`
	MozillaError          string `json:"mozilla_error,omitempty"`
	SystemTrusted         bool   `json:"system_trusted"`
	SystemError           string `json:"system_error,omitempty"`
	PresentedChainTrusted bool   `json:"presented_chain_trusted"`
}

type certJSONCert struct {
	Position           int       `json:"position"`
	Role               string    `json:"role"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SerialNumber       string    `json:"serial_number,omitempty"`
	SANs               []string  `json:"sans,omitempty"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	Validity           string    `json:"validity"`
	DaysUntilExpiry    int       `json:"days_until_expiry"`
	PublicKey          string    `json:"public_key"`
	PublicKeyClass     string    `json:"public_key_class,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	SignatureClass     string    `json:"signature_class,omitempty"`
	SHA256             string    `json:"sha256"`
	IsCA               bool      `json:"is_ca,omitempty"`
	TrustedAnchor      bool      `json:"trusted_anchor,omitempty"`
	PEM                string    `json:"pem,omitempty"`
}

type certJSONPath struct {
	Index             int                `json:"index"`
	Complete          bool               `json:"complete"`
	MozillaTrusted    bool               `json:"mozilla_trusted"`
	SystemTrusted     bool               `json:"system_trusted"`
	UsesExternalCerts bool               `json:"uses_external_certs,omitempty"`
	HasCrossSigned    bool               `json:"has_cross_signed,omitempty"`
	MissingIssuer     string             `json:"missing_issuer,omitempty"`
	Chain             []certJSONPathNode `json:"chain"`
}

type certJSONPathNode struct {
	Role             string `json:"role,omitempty"`
	Subject          string `json:"subject"`
	Issuer           string `json:"issuer,omitempty"`
	SHA256           string `json:"sha256,omitempty"`
	Source           string `json:"source,omitempty"`
	Presented        bool   `json:"presented,omitempty"`
	TrustedAnchor    bool   `json:"trusted_anchor,omitempty"`
	CrossSignedGroup int    `json:"cross_signed_group,omitempty"`
	Missing          bool   `json:"missing,omitempty"`
}

func buildJSONCert(rec *certutil.CertRecord) certJSONCert {
	return certJSONCert{
		Position:           rec.Position,
		Role:               rec.Role,
		Subject:            rec.Subject,
		Issuer:             rec.Issuer,
		SerialNumber:       rec.SerialNumber,
		SANs:               rec.SANs,
		NotBefore:          rec.NotBefore,
		NotAfter:           rec.NotAfter,
		Validity:           rec.ValidityStatus,
		DaysUntilExpiry:    rec.DaysUntilExpiry,
		PublicKey:          formatPublicKeyShort(rec),
		PublicKeyClass:     rec.PublicKeyCategory,
		SignatureAlgorithm: rec.SignatureAlgorithm,
		SignatureClass:     rec.SignatureCategory,
		SHA256:             rec.SHA256Fingerprint,
		IsCA:               rec.IsCA,
		TrustedAnchor:      rec.TrustedAnchor,
		PEM:                rec.PEM,
	}
}

// WriteCertJSON writes a streamlined, machine-parsable certificate chain JSON document to w.
func WriteCertJSON(w io.Writer, r *certanalysis.Report) error {
	if r == nil {
		return WriteJSON(w, nil)
	}

	presented := make([]certJSONCert, 0, len(r.PresentedChain))
	for _, rec := range r.PresentedChain {
		if rec == nil {
			continue
		}
		presented = append(presented, buildJSONCert(rec))
	}

	paths := make([]certJSONPath, 0, len(r.ReconstructedPaths))
	for _, p := range r.ReconstructedPaths {
		nodes := make([]certJSONPathNode, 0, len(p.Certificates))
		for _, n := range p.Certificates {
			if n.IsMissing {
				nodes = append(nodes, certJSONPathNode{
					Subject: n.MissingSubject,
					Missing: true,
				})
				continue
			}
			if n.CertRecord == nil {
				continue
			}
			nodes = append(nodes, certJSONPathNode{
				Role:             n.CertRecord.Role,
				Subject:          n.CertRecord.Subject,
				Issuer:           n.CertRecord.Issuer,
				SHA256:           n.CertRecord.SHA256Fingerprint,
				Source:           n.CertRecord.Source,
				Presented:        n.InPresentedChain,
				TrustedAnchor:    n.CertRecord.TrustedAnchor,
				CrossSignedGroup: n.CrossSignedGroup,
			})
		}
		paths = append(paths, certJSONPath{
			Index:             p.PathIndex,
			Complete:          p.Complete,
			MozillaTrusted:    p.TrustedByMozilla,
			SystemTrusted:     p.TrustedBySystem,
			UsesExternalCerts: p.UsesExternalCerts,
			HasCrossSigned:    p.HasCrossSigned,
			MissingIssuer:     p.MissingIssuer,
			Chain:             nodes,
		})
	}

	dto := certJSONReport{
		Type:       "cert",
		ObservedAt: r.ObservedAt,
		Target:     buildJSONTarget(r.Target, "", ""),
		Trust: certJSONTrust{
			Valid:                 isPresentedChainTimeValid(r.PresentedChain),
			HostnameValid:         r.Trust.HostnameValid,
			HostnameError:         r.Trust.HostnameError,
			MozillaTrusted:        r.Trust.MozillaTrusted,
			MozillaError:          r.Trust.MozillaError,
			SystemTrusted:         r.Trust.SystemTrusted,
			SystemError:           r.Trust.SystemError,
			PresentedChainTrusted: r.Trust.PresentedChainOnlyTrusted,
		},
		PresentedChain:     presented,
		ReconstructedPaths: paths,
		Findings:           buildJSONFindings(r.Findings),
		Errors:             r.Errors,
	}
	return WriteJSON(w, dto)
}

// --- PQC JSON DTO ---

type pqcJSONReport struct {
	Type             string           `json:"type"`
	ObservedAt       time.Time        `json:"observed_at"`
	Target           *jsonTarget      `json:"target,omitempty"`
	KeyEstablishment pqcJSONKeyEst    `json:"key_establishment"`
	Authentication   pqcJSONAuth      `json:"authentication"`
	CertificateChain pqcJSONCertChain `json:"certificate_chain"`
	CNSA2            pqcJSONCNSA2     `json:"cnsa_2_0"`
	Findings         []jsonFinding    `json:"findings"`
	Errors           []string         `json:"errors,omitempty"`
}

type pqcJSONKeyEst struct {
	Status                  string   `json:"status"`
	NegotiatedGroup         string   `json:"negotiated_group,omitempty"`
	NegotiatedClass         string   `json:"negotiated_class,omitempty"`
	SupportedPurePQ         []string `json:"supported_pure_pq,omitempty"`
	SupportedHybridPQ       []string `json:"supported_hybrid_pq,omitempty"`
	SupportedExperimentalPQ []string `json:"supported_experimental_pq,omitempty"`
	SupportedClassical      []string `json:"supported_classical,omitempty"`
	Summary                 string   `json:"summary"`
}

type pqcJSONAuth struct {
	QuantumResistant bool   `json:"quantum_resistant"`
	LeafPublicKey    string `json:"leaf_public_key,omitempty"`
	LeafSignature    string `json:"leaf_signature,omitempty"`
	Summary          string `json:"summary"`
}

type pqcJSONCertRole struct {
	Subject            string `json:"subject,omitempty"`
	Algorithm          string `json:"algorithm"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	PostQuantum        bool   `json:"post_quantum"`
	CNSA2Approved      bool   `json:"cnsa2_approved"`
	Source             string `json:"source,omitempty"`
}

type pqcJSONCertChain struct {
	Status        string            `json:"status"`
	Leaf          pqcJSONCertRole   `json:"leaf"`
	Intermediates []pqcJSONCertRole `json:"intermediates,omitempty"`
	Roots         []pqcJSONCertRole `json:"roots,omitempty"`
	Summary       string            `json:"summary"`
}

type pqcJSONCNSA2 struct {
	Policy           string                 `json:"policy"`
	ProfileReference string                 `json:"profile_reference,omitempty"`
	Criteria         []pqcJSONCNSA2Criteria `json:"criteria"`
}

type pqcJSONCNSA2Criteria struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Requirement string                `json:"requirement"`
	Observed    string                `json:"observed"`
	Status      model.CriterionStatus `json:"status"`
	Explanation string                `json:"explanation,omitempty"`
}

func mapCertRoles(roles []pqcanalysis.CertRolePQC) []pqcJSONCertRole {
	if len(roles) == 0 {
		return nil
	}
	out := make([]pqcJSONCertRole, 0, len(roles))
	for _, r := range roles {
		out = append(out, pqcJSONCertRole{
			Subject:            r.Subject,
			Algorithm:          r.Algorithm,
			SignatureAlgorithm: r.SignatureAlgorithm,
			PostQuantum:        r.PostQuantum,
			CNSA2Approved:      r.CNSA2Approved,
			Source:             r.Source,
		})
	}
	return out
}

// WritePQCJSON writes a streamlined, machine-parsable PQC and CNSA 2.0 JSON document to w.
func WritePQCJSON(w io.Writer, r *pqcanalysis.Report) error {
	if r == nil {
		return WriteJSON(w, nil)
	}

	criteria := make([]pqcJSONCNSA2Criteria, 0, len(r.CNSA2.Criteria))
	for _, c := range r.CNSA2.Criteria {
		criteria = append(criteria, pqcJSONCNSA2Criteria{
			ID:          c.ID,
			Name:        c.Name,
			Requirement: c.Requirement,
			Observed:    c.Observed,
			Status:      c.Status,
			Explanation: c.Explanation,
		})
	}

	dto := pqcJSONReport{
		Type:       "pqc",
		ObservedAt: r.ObservedAt,
		Target:     buildJSONTarget(r.Target, "", ""),
		KeyEstablishment: pqcJSONKeyEst{
			Status:                  r.KeyEstablishment.Status,
			NegotiatedGroup:         r.KeyEstablishment.NegotiatedGroup,
			NegotiatedClass:         r.KeyEstablishment.NegotiatedCategory,
			SupportedPurePQ:         r.KeyEstablishment.SupportedPurePQ,
			SupportedHybridPQ:       r.KeyEstablishment.SupportedHybridPQ,
			SupportedExperimentalPQ: r.KeyEstablishment.SupportedExperimentalPQ,
			SupportedClassical:      r.KeyEstablishment.SupportedClassical,
			Summary:                 r.KeyEstablishment.Summary,
		},
		Authentication: pqcJSONAuth{
			QuantumResistant: r.Authentication.QuantumResistantAuth,
			LeafPublicKey:    r.Authentication.LeafPublicKey,
			LeafSignature:    r.Authentication.LeafSignature,
			Summary:          r.Authentication.Summary,
		},
		CertificateChain: pqcJSONCertChain{
			Status: r.CertificateChain.OverallStatus,
			Leaf: pqcJSONCertRole{
				Subject:            r.CertificateChain.Leaf.Subject,
				Algorithm:          r.CertificateChain.Leaf.Algorithm,
				SignatureAlgorithm: r.CertificateChain.Leaf.SignatureAlgorithm,
				PostQuantum:        r.CertificateChain.Leaf.PostQuantum,
				CNSA2Approved:      r.CertificateChain.Leaf.CNSA2Approved,
				Source:             r.CertificateChain.Leaf.Source,
			},
			Intermediates: mapCertRoles(r.CertificateChain.Intermediates),
			Roots:         mapCertRoles(r.CertificateChain.Roots),
			Summary:       r.CertificateChain.Summary,
		},
		CNSA2: pqcJSONCNSA2{
			Policy:           r.CNSA2.PolicySource,
			ProfileReference: r.CNSA2.ProfileReference,
			Criteria:         criteria,
		},
		Findings: buildJSONFindings(r.Findings),
		Errors:   r.Errors,
	}
	return WriteJSON(w, dto)
}
