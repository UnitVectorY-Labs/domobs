package certutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestExtractAndSignatureVerification(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}

	caSKI := []byte{0x01, 0x02, 0x03, 0x04}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x10ab),
		Subject:               pkix.Name{CommonName: "Test Root CA", Organization: []string{"Domobs Test"}},
		NotBefore:             now.Add(-365 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          caSKI,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	sanURI, _ := url.Parse("https://leaf.example/id")
	leafSKI := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x20cd),
		Subject:               pkix.Name{CommonName: "leaf.example"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{"leaf.example", "www.leaf.example"},
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.5")},
		EmailAddresses:        []string{"ops@leaf.example"},
		URIs:                  []*url.URL{sanURI},
		SubjectKeyId:          leafSKI,
		AuthorityKeyId:        caSKI,
		IssuingCertificateURL: []string{"http://ca.example/issuer.crt"},
		OCSPServer:            []string{"http://ocsp.example/"},
		CRLDistributionPoints: []string{"http://crl.example/ca.crl"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	otherTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "Other CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	otherDER, err := x509.CreateCertificate(rand.Reader, otherTmpl, otherTmpl, &otherKey.PublicKey, otherKey)
	if err != nil {
		t.Fatalf("create other cert: %v", err)
	}
	otherCert, err := x509.ParseCertificate(otherDER)
	if err != nil {
		t.Fatalf("parse other cert: %v", err)
	}

	t.Run("nil cert returns nil", func(t *testing.T) {
		if Extract(nil, now, true) != nil {
			t.Fatal("expected nil for nil cert")
		}
		if IsSignatureSelfSigned(nil) {
			t.Error("expected IsSignatureSelfSigned(nil) == false")
		}
		if VerifySignatureFrom(nil, caCert) || VerifySignatureFrom(leafCert, nil) {
			t.Error("expected VerifySignatureFrom with nil to be false")
		}
		if EncodePEM(nil) != "" {
			t.Error("expected empty PEM for nil bytes")
		}
	})

	t.Run("root CA metadata and PEM off", func(t *testing.T) {
		rec := Extract(caCert, now, false)
		if rec.Role != "root" {
			t.Errorf("Role = %q, want root", rec.Role)
		}
		if !rec.IsSelfSigned {
			t.Error("expected IsSelfSigned == true")
		}
		if !rec.BasicConstraintsValid || !rec.IsCA {
			t.Errorf("expected BasicConstraintsValid=true, IsCA=true")
		}
		if rec.PathLenConstraint == nil || *rec.PathLenConstraint != 1 {
			t.Errorf("PathLenConstraint = %v, want 1", rec.PathLenConstraint)
		}
		if rec.SerialNumber != "10:AB" {
			t.Errorf("SerialNumber = %q, want 10:AB", rec.SerialNumber)
		}
		if rec.PEM != "" {
			t.Errorf("expected empty PEM when includePEM=false, got %d bytes", len(rec.PEM))
		}
		if rec.SKI != "01:02:03:04" {
			t.Errorf("SKI = %q, want 01:02:03:04", rec.SKI)
		}
		if len(rec.KeyUsage) != 2 || rec.KeyUsage[0] != "CertSign" || rec.KeyUsage[1] != "CRLSign" {
			t.Errorf("KeyUsage = %v, want [CertSign CRLSign]", rec.KeyUsage)
		}
	})

	t.Run("leaf metadata and PEM on", func(t *testing.T) {
		rec := Extract(leafCert, now, true)
		if rec.Role != "leaf" {
			t.Errorf("Role = %q, want leaf", rec.Role)
		}
		if rec.IsSelfSigned {
			t.Error("expected leaf IsSelfSigned == false")
		}
		if rec.SubjectCN != "leaf.example" || rec.IssuerCN != "Test Root CA" {
			t.Errorf("SubjectCN=%q IssuerCN=%q", rec.SubjectCN, rec.IssuerCN)
		}
		if rec.ValidityStatus != "valid" || rec.DaysUntilExpiry != 90 {
			t.Errorf("ValidityStatus=%q DaysUntilExpiry=%d, want valid/90", rec.ValidityStatus, rec.DaysUntilExpiry)
		}
		if rec.PublicKeyAlgorithm != "ECDSA" || rec.PublicKeyParameters != "P-256" || rec.PublicKeyBits != 256 {
			t.Errorf("PubKey = %s/%s/%d", rec.PublicKeyAlgorithm, rec.PublicKeyParameters, rec.PublicKeyBits)
		}
		if rec.SignatureAlgorithm != "ECDSA-SHA384" {
			t.Errorf("SignatureAlgorithm = %q, want ECDSA-SHA384", rec.SignatureAlgorithm)
		}

		wantHash := sha256.Sum256(leafCert.Raw)
		if rec.SHA256Hex != hex.EncodeToString(wantHash[:]) {
			t.Errorf("SHA256Hex mismatch")
		}
		if strings.Count(rec.SHA256Fingerprint, ":") != 31 {
			t.Errorf("SHA256Fingerprint format unexpected: %q", rec.SHA256Fingerprint)
		}
		wantSPKI := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
		if rec.SPKISHA256Hex != hex.EncodeToString(wantSPKI[:]) {
			t.Errorf("SPKISHA256Hex mismatch")
		}
		if rec.SKI != "AA:BB:CC:DD" || rec.AKI != "01:02:03:04" {
			t.Errorf("SKI=%q AKI=%q", rec.SKI, rec.AKI)
		}
		if len(rec.SANs) != 5 {
			t.Errorf("SANs = %v, want 5 entries", rec.SANs)
		}
		if len(rec.KeyUsage) != 2 || len(rec.ExtKeyUsage) != 2 {
			t.Errorf("KeyUsage=%v ExtKeyUsage=%v", rec.KeyUsage, rec.ExtKeyUsage)
		}
		if len(rec.CAIssuersURLs) != 1 || rec.CAIssuersURLs[0] != "http://ca.example/issuer.crt" {
			t.Errorf("CAIssuersURLs = %v", rec.CAIssuersURLs)
		}
		if len(rec.OCSPURLs) != 1 || rec.OCSPURLs[0] != "http://ocsp.example/" {
			t.Errorf("OCSPURLs = %v", rec.OCSPURLs)
		}
		if len(rec.CRLDistributionPoints) != 1 || rec.CRLDistributionPoints[0] != "http://crl.example/ca.crl" {
			t.Errorf("CRLDistributionPoints = %v", rec.CRLDistributionPoints)
		}
		block, _ := pem.Decode([]byte(rec.PEM))
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("expected valid CERTIFICATE PEM block, got %q", rec.PEM)
		}
	})

	t.Run("validity status expired and not_yet_valid", func(t *testing.T) {
		expired := Extract(leafCert, leafCert.NotAfter.Add(time.Hour), false)
		if expired.ValidityStatus != "expired" {
			t.Errorf("ValidityStatus = %q, want expired", expired.ValidityStatus)
		}
		notYet := Extract(leafCert, leafCert.NotBefore.Add(-time.Hour), false)
		if notYet.ValidityStatus != "not_yet_valid" {
			t.Errorf("ValidityStatus = %q, want not_yet_valid", notYet.ValidityStatus)
		}
	})

	t.Run("cryptographic signature verification", func(t *testing.T) {
		if !IsSignatureSelfSigned(caCert) {
			t.Error("expected CA cert to verify as self-signed")
		}
		if IsSignatureSelfSigned(leafCert) {
			t.Error("expected leaf cert NOT to verify as self-signed")
		}
		if !VerifySignatureFrom(leafCert, caCert) {
			t.Error("expected leaf cert to verify under CA cert")
		}
		if VerifySignatureFrom(leafCert, otherCert) {
			t.Error("expected leaf cert NOT to verify under unrelated cert")
		}
	})
}
