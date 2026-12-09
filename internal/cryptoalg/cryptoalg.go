// Package cryptoalg classifies TLS key exchange groups, TLS protocol versions,
// TLS cipher suites, X.509 signature algorithms, and X.509 public keys,
// including post-quantum (FIPS 203/204/205) and CNSA 2.0 readiness metadata.
package cryptoalg

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strings"
)

// Key exchange group and algorithm category constants.
const (
	CategoryPurePQ         = "pure_pq"
	CategoryHybridPQ       = "hybrid_pq"
	CategoryExperimentalPQ = "experimental_pq"
	CategoryClassical      = "classical"
	CategoryLegacy         = "legacy"
	CategoryUnknown        = "unknown"
)

// TLS NamedGroup IDs not exposed as constants in Go's crypto/tls.
const (
	CurveMLKEM512              tls.CurveID = 0x0200
	CurveMLKEM768              tls.CurveID = 0x0201
	CurveX25519Kyber768Draft00 tls.CurveID = 0x6399
	CurveX448                  tls.CurveID = 0x001e
)

// GroupInfo describes a TLS key exchange NamedGroup.
type GroupInfo struct {
	ID            uint16 `json:"id"`
	Name          string `json:"name"`
	IANAName      string `json:"iana_name,omitempty"`
	Category      string `json:"category"`
	Standard      string `json:"standard,omitempty"`
	NISTLevel     int    `json:"nist_level,omitempty"`
	PostQuantum   bool   `json:"post_quantum"`
	CNSA2Approved bool   `json:"cnsa2_approved"`
	Deprecated    bool   `json:"deprecated"`
}

// ClassifyGroup returns classification metadata for a TLS CurveID / NamedGroup.
func ClassifyGroup(id tls.CurveID) GroupInfo {
	switch id {
	case tls.X25519MLKEM768:
		return GroupInfo{
			ID:          uint16(id),
			Name:        "X25519MLKEM768",
			IANAName:    "X25519MLKEM768",
			Category:    CategoryHybridPQ,
			Standard:    "RFC 10024 / FIPS 203",
			NISTLevel:   3,
			PostQuantum: true,
		}
	case tls.SecP256r1MLKEM768:
		return GroupInfo{
			ID:          uint16(id),
			Name:        "SecP256r1MLKEM768",
			IANAName:    "SecP256r1MLKEM768",
			Category:    CategoryHybridPQ,
			Standard:    "RFC 10024 / FIPS 203",
			NISTLevel:   3,
			PostQuantum: true,
		}
	case tls.SecP384r1MLKEM1024:
		return GroupInfo{
			ID:          uint16(id),
			Name:        "SecP384r1MLKEM1024",
			IANAName:    "SecP384r1MLKEM1024",
			Category:    CategoryHybridPQ,
			Standard:    "RFC 10024 / FIPS 203",
			NISTLevel:   5,
			PostQuantum: true,
		}
	case tls.MLKEM1024:
		return GroupInfo{
			ID:            uint16(id),
			Name:          "ML-KEM-1024",
			IANAName:      "MLKEM1024",
			Category:      CategoryPurePQ,
			Standard:      "FIPS 203",
			NISTLevel:     5,
			PostQuantum:   true,
			CNSA2Approved: true,
		}
	case CurveMLKEM512:
		return GroupInfo{
			ID:          uint16(id),
			Name:        "ML-KEM-512",
			IANAName:    "MLKEM512",
			Category:    CategoryPurePQ,
			Standard:    "FIPS 203",
			NISTLevel:   1,
			PostQuantum: true,
		}
	case CurveMLKEM768:
		return GroupInfo{
			ID:          uint16(id),
			Name:        "ML-KEM-768",
			IANAName:    "MLKEM768",
			Category:    CategoryPurePQ,
			Standard:    "FIPS 203",
			NISTLevel:   3,
			PostQuantum: true,
		}
	case CurveX25519Kyber768Draft00:
		return GroupInfo{
			ID:          uint16(id),
			Name:        "X25519Kyber768Draft00",
			IANAName:    "X25519Kyber768Draft00",
			Category:    CategoryExperimentalPQ,
			Standard:    "draft-tls-westerbaan-xyber768d00",
			NISTLevel:   3,
			PostQuantum: true,
			Deprecated:  true,
		}
	case tls.X25519:
		return GroupInfo{
			ID:       uint16(id),
			Name:     "X25519",
			IANAName: "x25519",
			Category: CategoryClassical,
			Standard: "RFC 7748",
		}
	case CurveX448:
		return GroupInfo{
			ID:       uint16(id),
			Name:     "X448",
			IANAName: "x448",
			Category: CategoryClassical,
			Standard: "RFC 7748",
		}
	case tls.CurveP256:
		return GroupInfo{
			ID:       uint16(id),
			Name:     "P-256",
			IANAName: "secp256r1",
			Category: CategoryClassical,
			Standard: "FIPS 186-5",
		}
	case tls.CurveP384:
		return GroupInfo{
			ID:       uint16(id),
			Name:     "P-384",
			IANAName: "secp384r1",
			Category: CategoryClassical,
			Standard: "FIPS 186-5",
		}
	case tls.CurveP521:
		return GroupInfo{
			ID:       uint16(id),
			Name:     "P-521",
			IANAName: "secp521r1",
			Category: CategoryClassical,
			Standard: "FIPS 186-5",
		}
	case 0:
		return GroupInfo{
			ID:         0,
			Name:       "None (RSA/Static)",
			Category:   CategoryLegacy,
			Deprecated: true,
		}
	default:
		return GroupInfo{
			ID:       uint16(id),
			Name:     fmt.Sprintf("Unknown (0x%04x)", uint16(id)),
			Category: CategoryUnknown,
		}
	}
}

// VersionInfo describes a TLS/SSL protocol version.
type VersionInfo struct {
	ID            uint16 `json:"id"`
	Name          string `json:"name"`
	Deprecated    bool   `json:"deprecated"`
	Insecure      bool   `json:"insecure"`
	CNSA2Approved bool   `json:"cnsa2_approved"`
}

// ClassifyVersion returns classification metadata for a TLS protocol version.
func ClassifyVersion(version uint16) VersionInfo {
	switch version {
	case 0x0300:
		return VersionInfo{
			ID:         version,
			Name:       "SSL 3.0",
			Deprecated: true,
			Insecure:   true,
		}
	case tls.VersionTLS10:
		return VersionInfo{
			ID:         version,
			Name:       "TLS 1.0",
			Deprecated: true,
			Insecure:   true,
		}
	case tls.VersionTLS11:
		return VersionInfo{
			ID:         version,
			Name:       "TLS 1.1",
			Deprecated: true,
			Insecure:   true,
		}
	case tls.VersionTLS12:
		return VersionInfo{
			ID:   version,
			Name: "TLS 1.2",
		}
	case tls.VersionTLS13:
		return VersionInfo{
			ID:            version,
			Name:          "TLS 1.3",
			CNSA2Approved: true,
		}
	default:
		return VersionInfo{
			ID:   version,
			Name: fmt.Sprintf("Unknown (0x%04x)", version),
		}
	}
}

// CipherSuiteInfo describes a TLS cipher suite.
type CipherSuiteInfo struct {
	ID             uint16 `json:"id"`
	Name           string `json:"name"`
	TLS13          bool   `json:"tls13"`
	AEAD           bool   `json:"aead"`
	ForwardSecrecy bool   `json:"forward_secrecy"`
	Weak           bool   `json:"weak"`
	Insecure       bool   `json:"insecure"`
	CNSA2Approved  bool   `json:"cnsa2_approved"`
	Reason         string `json:"reason,omitempty"`
}

// ClassifyCipherSuite returns classification metadata for a TLS cipher suite ID.
func ClassifyCipherSuite(id uint16) CipherSuiteInfo {
	name := tls.CipherSuiteName(id)

	switch id {
	case tls.TLS_AES_128_GCM_SHA256:
		return CipherSuiteInfo{
			ID:             id,
			Name:           name,
			TLS13:          true,
			AEAD:           true,
			ForwardSecrecy: true,
		}
	case tls.TLS_AES_256_GCM_SHA384:
		return CipherSuiteInfo{
			ID:             id,
			Name:           name,
			TLS13:          true,
			AEAD:           true,
			ForwardSecrecy: true,
			CNSA2Approved:  true,
		}
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return CipherSuiteInfo{
			ID:             id,
			Name:           name,
			TLS13:          true,
			AEAD:           true,
			ForwardSecrecy: true,
		}
	}

	info := CipherSuiteInfo{
		ID:   id,
		Name: name,
	}

	upper := strings.ToUpper(name)
	if strings.Contains(upper, "_ECDHE_") || strings.Contains(upper, "_DHE_") {
		info.ForwardSecrecy = true
	}
	if strings.Contains(upper, "_GCM_") || strings.Contains(upper, "CHACHA20_POLY1305") || strings.Contains(upper, "_CCM") {
		info.AEAD = true
	}

	var reasons []string
	if strings.Contains(upper, "RC4") {
		info.Insecure = true
		info.Weak = true
		reasons = append(reasons, "uses broken RC4 stream cipher")
	}
	if strings.Contains(upper, "3DES") || strings.Contains(upper, "_DES_") {
		info.Insecure = true
		info.Weak = true
		reasons = append(reasons, "uses 3DES/DES cipher")
	}
	if strings.Contains(upper, "_NULL_") || strings.Contains(upper, "EXPORT") || strings.Contains(upper, "ANON") {
		info.Insecure = true
		info.Weak = true
		reasons = append(reasons, "uses null, export, or anonymous cryptography")
	}
	if strings.HasSuffix(upper, "_MD5") {
		info.Insecure = true
		info.Weak = true
		reasons = append(reasons, "uses broken MD5 MAC")
	}
	if strings.Contains(upper, "_CBC_") {
		info.Weak = true
		reasons = append(reasons, "uses CBC mode without AEAD")
	}
	if strings.HasSuffix(upper, "_SHA") {
		info.Weak = true
		reasons = append(reasons, "uses deprecated SHA-1 MAC")
	}
	if !info.ForwardSecrecy && strings.HasPrefix(upper, "TLS_RSA_") {
		info.Weak = true
		reasons = append(reasons, "lacks forward secrecy (static RSA key exchange)")
	}
	if len(reasons) > 0 {
		info.Reason = strings.Join(reasons, "; ")
	}

	return info
}

// SigAlgInfo describes an X.509 certificate signature algorithm.
type SigAlgInfo struct {
	Name          string `json:"name"`
	Category      string `json:"category"`
	PostQuantum   bool   `json:"post_quantum"`
	Weak          bool   `json:"weak"`
	CNSA2Approved bool   `json:"cnsa2_approved"`
	Standard      string `json:"standard,omitempty"`
}

// ClassifySignatureAlgorithm classifies the signature algorithm of an X.509 certificate.
func ClassifySignatureAlgorithm(cert *x509.Certificate) SigAlgInfo {
	if cert == nil {
		return SigAlgInfo{Name: "Unknown", Category: CategoryUnknown}
	}

	switch cert.SignatureAlgorithm {
	case x509.MLDSA44:
		return SigAlgInfo{
			Name:        "ML-DSA-44",
			Category:    CategoryPurePQ,
			PostQuantum: true,
			Standard:    "FIPS 204",
		}
	case x509.MLDSA65:
		return SigAlgInfo{
			Name:        "ML-DSA-65",
			Category:    CategoryPurePQ,
			PostQuantum: true,
			Standard:    "FIPS 204",
		}
	case x509.MLDSA87:
		return SigAlgInfo{
			Name:          "ML-DSA-87",
			Category:      CategoryPurePQ,
			PostQuantum:   true,
			CNSA2Approved: true,
			Standard:      "FIPS 204",
		}
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
		x509.PureEd25519:
		return SigAlgInfo{
			Name:     cert.SignatureAlgorithm.String(),
			Category: CategoryClassical,
		}
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA,
		x509.ECDSAWithSHA1, x509.DSAWithSHA1, x509.DSAWithSHA256:
		return SigAlgInfo{
			Name:     cert.SignatureAlgorithm.String(),
			Category: CategoryClassical,
			Weak:     true,
		}
	}

	// Fallback: inspect raw ASN.1 signatureAlgorithm OID (e.g., for SLH-DSA or unrecognized PQ OIDs).
	if oid, ok := extractCertSignatureOID(cert.Raw); ok {
		if info, matched := classifyPQOID(oid); matched {
			return info
		}
		return SigAlgInfo{
			Name:     oid.String(),
			Category: CategoryUnknown,
		}
	}

	return SigAlgInfo{
		Name:     "Unknown",
		Category: CategoryUnknown,
	}
}

// PubKeyInfo describes an X.509 certificate public key.
type PubKeyInfo struct {
	Algorithm     string `json:"algorithm"`
	Parameters    string `json:"parameters,omitempty"`
	BitSize       int    `json:"bit_size,omitempty"`
	Category      string `json:"category"`
	PostQuantum   bool   `json:"post_quantum"`
	Weak          bool   `json:"weak"`
	CNSA2Approved bool   `json:"cnsa2_approved"`
	WeakReason    string `json:"weak_reason,omitempty"`
}

// ClassifyPublicKey classifies the public key of an X.509 certificate.
func ClassifyPublicKey(cert *x509.Certificate) PubKeyInfo {
	if cert == nil {
		return PubKeyInfo{Algorithm: "Unknown", Category: CategoryUnknown}
	}

	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		info := PubKeyInfo{
			Algorithm:  "RSA",
			Parameters: fmt.Sprintf("%d-bit", bits),
			BitSize:    bits,
			Category:   CategoryClassical,
		}
		if bits < 2048 {
			info.Weak = true
			info.WeakReason = fmt.Sprintf("RSA key size %d bits is below 2048-bit minimum", bits)
		}
		return info

	case *ecdsa.PublicKey:
		params := k.Curve.Params()
		bits := params.BitSize
		info := PubKeyInfo{
			Algorithm:  "ECDSA",
			Parameters: params.Name,
			BitSize:    bits,
			Category:   CategoryClassical,
		}
		if bits < 256 {
			info.Weak = true
			info.WeakReason = fmt.Sprintf("ECDSA curve %s (%d bits) is below 256-bit minimum", params.Name, bits)
		}
		return info

	case ed25519.PublicKey:
		return PubKeyInfo{
			Algorithm:  "Ed25519",
			Parameters: "Ed25519",
			BitSize:    256,
			Category:   CategoryClassical,
		}

	case *mldsa.PublicKey:
		params := k.Parameters()
		info := PubKeyInfo{
			Algorithm:   "ML-DSA",
			Parameters:  params.String(),
			BitSize:     params.PublicKeySize() * 8,
			Category:    CategoryPurePQ,
			PostQuantum: true,
		}
		switch params {
		case mldsa.MLDSA44():
			info.Parameters = "ML-DSA-44"
		case mldsa.MLDSA65():
			info.Parameters = "ML-DSA-65"
		case mldsa.MLDSA87():
			info.Parameters = "ML-DSA-87"
			info.CNSA2Approved = true
		}
		return info

	case *dsa.PublicKey:
		bits := 0
		if k.P != nil {
			bits = k.P.BitLen()
		}
		return PubKeyInfo{
			Algorithm:  "DSA",
			Parameters: fmt.Sprintf("%d-bit", bits),
			BitSize:    bits,
			Category:   CategoryClassical,
			Weak:       true,
			WeakReason: "DSA is deprecated",
		}
	}

	// Fallback: inspect raw SPKI ASN.1 OID (e.g., SLH-DSA or unsupported PQ public keys).
	if oid, bitLen, ok := extractSPKIOID(cert.RawSubjectPublicKeyInfo); ok {
		if info, matched := classifyPQPubKeyOID(oid, bitLen); matched {
			return info
		}
		return PubKeyInfo{
			Algorithm: oid.String(),
			BitSize:   bitLen,
			Category:  CategoryUnknown,
		}
	}

	return PubKeyInfo{
		Algorithm: "Unknown",
		Category:  CategoryUnknown,
	}
}

type rawCertificate struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

func extractCertSignatureOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var c rawCertificate
	if _, err := asn1.Unmarshal(raw, &c); err != nil {
		return nil, false
	}
	if len(c.SignatureAlgorithm.Algorithm) == 0 {
		return nil, false
	}
	return c.SignatureAlgorithm.Algorithm, true
}

type rawSPKI struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

func extractSPKIOID(rawSPKIBytes []byte) (asn1.ObjectIdentifier, int, bool) {
	if len(rawSPKIBytes) == 0 {
		return nil, 0, false
	}
	var spki rawSPKI
	if _, err := asn1.Unmarshal(rawSPKIBytes, &spki); err != nil {
		return nil, 0, false
	}
	if len(spki.Algorithm.Algorithm) == 0 {
		return nil, 0, false
	}
	return spki.Algorithm.Algorithm, spki.SubjectPublicKey.BitLength, true
}

type pqAlgSpec struct {
	algorithm     string
	name          string
	standard      string
	cnsa2Approved bool
}

var pqOIDSpecs = map[string]pqAlgSpec{
	// NIST FIPS 204 ML-DSA (2.16.840.1.101.3.4.3.17-19)
	"2.16.840.1.101.3.4.3.17": {algorithm: "ML-DSA", name: "ML-DSA-44", standard: "FIPS 204"},
	"2.16.840.1.101.3.4.3.18": {algorithm: "ML-DSA", name: "ML-DSA-65", standard: "FIPS 204"},
	"2.16.840.1.101.3.4.3.19": {algorithm: "ML-DSA", name: "ML-DSA-87", standard: "FIPS 204", cnsa2Approved: true},
	// NIST FIPS 205 SLH-DSA (2.16.840.1.101.3.4.3.20-31)
	"2.16.840.1.101.3.4.3.20": {algorithm: "SLH-DSA", name: "SLH-DSA-SHA2-128s", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.21": {algorithm: "SLH-DSA", name: "SLH-DSA-SHA2-128f", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.22": {algorithm: "SLH-DSA", name: "SLH-DSA-SHA2-192s", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.23": {algorithm: "SLH-DSA", name: "SLH-DSA-SHA2-192f", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.24": {algorithm: "SLH-DSA", name: "SLH-DSA-SHA2-256s", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.25": {algorithm: "SLH-DSA", name: "SLH-DSA-SHA2-256f", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.26": {algorithm: "SLH-DSA", name: "SLH-DSA-SHAKE-128s", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.27": {algorithm: "SLH-DSA", name: "SLH-DSA-SHAKE-128f", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.28": {algorithm: "SLH-DSA", name: "SLH-DSA-SHAKE-192s", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.29": {algorithm: "SLH-DSA", name: "SLH-DSA-SHAKE-192f", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.30": {algorithm: "SLH-DSA", name: "SLH-DSA-SHAKE-256s", standard: "FIPS 205"},
	"2.16.840.1.101.3.4.3.31": {algorithm: "SLH-DSA", name: "SLH-DSA-SHAKE-256f", standard: "FIPS 205"},
}

func classifyPQOID(oid asn1.ObjectIdentifier) (SigAlgInfo, bool) {
	spec, ok := pqOIDSpecs[oid.String()]
	if !ok {
		return SigAlgInfo{}, false
	}
	return SigAlgInfo{
		Name:          spec.name,
		Category:      CategoryPurePQ,
		PostQuantum:   true,
		CNSA2Approved: spec.cnsa2Approved,
		Standard:      spec.standard,
	}, true
}

func classifyPQPubKeyOID(oid asn1.ObjectIdentifier, bitLen int) (PubKeyInfo, bool) {
	spec, ok := pqOIDSpecs[oid.String()]
	if !ok {
		return PubKeyInfo{}, false
	}
	return PubKeyInfo{
		Algorithm:     spec.algorithm,
		Parameters:    spec.name,
		BitSize:       bitLen,
		Category:      CategoryPurePQ,
		PostQuantum:   true,
		CNSA2Approved: spec.cnsa2Approved,
	}, true
}
