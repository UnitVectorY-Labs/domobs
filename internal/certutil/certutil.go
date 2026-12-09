// Package certutil extracts normalized X.509 certificate metadata, encodes PEM,
// and performs cryptographic signature verification helpers.
package certutil

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/cryptoalg"
)

// CertRecord holds an X.509 certificate along with its extracted metadata.
type CertRecord struct {
	Cert                  *x509.Certificate `json:"-"`
	Raw                   []byte            `json:"-"`
	Position              int               `json:"position"`
	Role                  string            `json:"role"`
	Source                string            `json:"source,omitempty"`
	TrustedAnchor         bool              `json:"trusted_anchor"`
	Subject               string            `json:"subject"`
	SubjectCN             string            `json:"subject_cn,omitempty"`
	Issuer                string            `json:"issuer"`
	IssuerCN              string            `json:"issuer_cn,omitempty"`
	SerialNumber          string            `json:"serial_number"`
	SANs                  []string          `json:"sans,omitempty"`
	NotBefore             time.Time         `json:"not_before"`
	NotAfter              time.Time         `json:"not_after"`
	ValidityStatus        string            `json:"validity_status"`
	DaysUntilExpiry       int               `json:"days_until_expiry"`
	PublicKeyAlgorithm    string            `json:"public_key_algorithm"`
	PublicKeyParameters   string            `json:"public_key_parameters,omitempty"`
	PublicKeyBits         int               `json:"public_key_bits,omitempty"`
	PublicKeyCategory     string            `json:"public_key_category"`
	PublicKeyWeak         bool              `json:"public_key_weak"`
	SignatureAlgorithm    string            `json:"signature_algorithm"`
	SignatureCategory     string            `json:"signature_category"`
	SignatureWeak         bool              `json:"signature_weak"`
	SHA256Fingerprint     string            `json:"sha256_fingerprint"`
	SHA256Hex             string            `json:"sha256_hex"`
	SPKISHA256Hex         string            `json:"spki_sha256_hex"`
	SKI                   string            `json:"ski,omitempty"`
	AKI                   string            `json:"aki,omitempty"`
	BasicConstraintsValid bool              `json:"basic_constraints_valid"`
	IsCA                  bool              `json:"is_ca"`
	PathLenConstraint     *int              `json:"path_len_constraint,omitempty"`
	KeyUsage              []string          `json:"key_usage,omitempty"`
	ExtKeyUsage           []string          `json:"ext_key_usage,omitempty"`
	CAIssuersURLs         []string          `json:"ca_issuers_urls,omitempty"`
	OCSPURLs              []string          `json:"ocsp_urls,omitempty"`
	CRLDistributionPoints []string          `json:"crl_distribution_points,omitempty"`
	IsSelfSigned          bool              `json:"is_self_signed"`
	PEM                   string            `json:"pem,omitempty"`
}

// Extract builds a CertRecord from cert evaluated at time now.
// If includePEM is true, the PEM-encoded certificate is populated.
func Extract(cert *x509.Certificate, now time.Time, includePEM bool) *CertRecord {
	if cert == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	pubInfo := cryptoalg.ClassifyPublicKey(cert)
	sigInfo := cryptoalg.ClassifySignatureAlgorithm(cert)

	rawHash := sha256.Sum256(cert.Raw)
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	validityStatus := "valid"
	if now.Before(cert.NotBefore) {
		validityStatus = "not_yet_valid"
	} else if now.After(cert.NotAfter) {
		validityStatus = "expired"
	}
	daysUntilExpiry := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24.0))

	selfSigned := IsSignatureSelfSigned(cert)

	role := "unknown"
	if cert.BasicConstraintsValid && cert.IsCA {
		if selfSigned {
			role = "root"
		} else {
			role = "intermediate"
		}
	} else {
		role = "leaf"
	}

	var pathLen *int
	if cert.BasicConstraintsValid && cert.IsCA && (cert.MaxPathLen > 0 || cert.MaxPathLenZero) {
		v := cert.MaxPathLen
		pathLen = &v
	}

	var serialHex string
	if cert.SerialNumber != nil {
		serialHex = formatColonHex(cert.SerialNumber.Bytes())
	}

	rec := &CertRecord{
		Cert:                  cert,
		Raw:                   cert.Raw,
		Position:              -1,
		Role:                  role,
		Subject:               cert.Subject.String(),
		SubjectCN:             cert.Subject.CommonName,
		Issuer:                cert.Issuer.String(),
		IssuerCN:              cert.Issuer.CommonName,
		SerialNumber:          serialHex,
		SANs:                  extractSANs(cert),
		NotBefore:             cert.NotBefore.UTC(),
		NotAfter:              cert.NotAfter.UTC(),
		ValidityStatus:        validityStatus,
		DaysUntilExpiry:       daysUntilExpiry,
		PublicKeyAlgorithm:    pubInfo.Algorithm,
		PublicKeyParameters:   pubInfo.Parameters,
		PublicKeyBits:         pubInfo.BitSize,
		PublicKeyCategory:     pubInfo.Category,
		PublicKeyWeak:         pubInfo.Weak,
		SignatureAlgorithm:    sigInfo.Name,
		SignatureCategory:     sigInfo.Category,
		SignatureWeak:         sigInfo.Weak,
		SHA256Fingerprint:     formatColonHex(rawHash[:]),
		SHA256Hex:             hex.EncodeToString(rawHash[:]),
		SPKISHA256Hex:         hex.EncodeToString(spkiHash[:]),
		SKI:                   formatColonHex(cert.SubjectKeyId),
		AKI:                   formatColonHex(cert.AuthorityKeyId),
		BasicConstraintsValid: cert.BasicConstraintsValid,
		IsCA:                  cert.IsCA,
		PathLenConstraint:     pathLen,
		KeyUsage:              formatKeyUsage(cert.KeyUsage),
		ExtKeyUsage:           formatExtKeyUsage(cert.ExtKeyUsage, cert.UnknownExtKeyUsage),
		CAIssuersURLs:         append([]string(nil), cert.IssuingCertificateURL...),
		OCSPURLs:              append([]string(nil), cert.OCSPServer...),
		CRLDistributionPoints: append([]string(nil), cert.CRLDistributionPoints...),
		IsSelfSigned:          selfSigned,
	}

	if includePEM {
		rec.PEM = EncodePEM(cert.Raw)
	}

	return rec
}

// EncodePEM returns the PEM encoding of raw DER certificate bytes.
func EncodePEM(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: raw,
	}))
}

// IsSignatureSelfSigned reports whether cert's signature cryptographically verifies
// under its own public key.
func IsSignatureSelfSigned(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	return VerifySignatureFrom(cert, cert)
}

// VerifySignatureFrom reports whether child's signature cryptographically verifies
// using parent's public key.
func VerifySignatureFrom(child, parent *x509.Certificate) bool {
	if child == nil || parent == nil {
		return false
	}
	if len(child.RawTBSCertificate) == 0 || len(child.Signature) == 0 {
		return false
	}
	return parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
}

func formatColonHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, ":")
}

func extractSANs(cert *x509.Certificate) []string {
	total := len(cert.DNSNames) + len(cert.IPAddresses) + len(cert.EmailAddresses) + len(cert.URIs)
	if total == 0 {
		return nil
	}
	sans := make([]string, 0, total)
	for _, dns := range cert.DNSNames {
		sans = append(sans, "DNS:"+dns)
	}
	for _, ip := range cert.IPAddresses {
		sans = append(sans, "IP:"+ip.String())
	}
	for _, email := range cert.EmailAddresses {
		sans = append(sans, "Email:"+email)
	}
	for _, u := range cert.URIs {
		sans = append(sans, "URI:"+u.String())
	}
	return sans
}

func formatKeyUsage(ku x509.KeyUsage) []string {
	if ku == 0 {
		return nil
	}
	type flag struct {
		bit  x509.KeyUsage
		name string
	}
	flags := []flag{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	}
	var out []string
	for _, f := range flags {
		if ku&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

func formatExtKeyUsage(ekus []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) []string {
	if len(ekus) == 0 && len(unknown) == 0 {
		return nil
	}
	out := make([]string, 0, len(ekus)+len(unknown))
	for _, eku := range ekus {
		switch eku {
		case x509.ExtKeyUsageAny:
			out = append(out, "Any")
		case x509.ExtKeyUsageServerAuth:
			out = append(out, "ServerAuth")
		case x509.ExtKeyUsageClientAuth:
			out = append(out, "ClientAuth")
		case x509.ExtKeyUsageCodeSigning:
			out = append(out, "CodeSigning")
		case x509.ExtKeyUsageEmailProtection:
			out = append(out, "EmailProtection")
		case x509.ExtKeyUsageIPSECEndSystem:
			out = append(out, "IPSECEndSystem")
		case x509.ExtKeyUsageIPSECTunnel:
			out = append(out, "IPSECTunnel")
		case x509.ExtKeyUsageIPSECUser:
			out = append(out, "IPSECUser")
		case x509.ExtKeyUsageTimeStamping:
			out = append(out, "TimeStamping")
		case x509.ExtKeyUsageOCSPSigning:
			out = append(out, "OCSPSigning")
		case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
			out = append(out, "MicrosoftServerGatedCrypto")
		case x509.ExtKeyUsageNetscapeServerGatedCrypto:
			out = append(out, "NetscapeServerGatedCrypto")
		case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
			out = append(out, "MicrosoftCommercialCodeSigning")
		case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
			out = append(out, "MicrosoftKernelCodeSigning")
		default:
			out = append(out, fmt.Sprintf("ExtKeyUsage(%d)", int(eku)))
		}
	}
	for _, oid := range unknown {
		out = append(out, oid.String())
	}
	return out
}
