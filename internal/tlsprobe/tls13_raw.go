package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"github.com/UnitVectorY-Labs/domobs/internal/model"
)

const (
	tlsRecordTypeAlert     byte = 0x15
	tlsRecordTypeHandshake byte = 0x16

	tlsHandshakeClientHello byte = 0x01
	tlsHandshakeServerHello byte = 0x02

	tlsVersion10 uint16 = 0x0301
	tlsVersion12 uint16 = 0x0303
	tlsVersion13 uint16 = 0x0304

	tlsExtServerName          uint16 = 0x0000
	tlsExtSupportedGroups     uint16 = 0x000a
	tlsExtSignatureAlgorithms uint16 = 0x000d
	tlsExtSupportedVersions   uint16 = 0x002b
	tlsExtKeyShare            uint16 = 0x0033

	tlsNamedGroupSecp256r1 uint16 = 0x0017
	tlsNamedGroupSecp384r1 uint16 = 0x0018
	tlsNamedGroupSecp521r1 uint16 = 0x0019
	tlsNamedGroupX25519    uint16 = 0x001d

	maxTLSRecordPayload    = 16384 + 256
	maxServerHelloAssembly = 65536
)

// RFC 8446 Section 4.1.3 HelloRetryRequest special random value.
var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// probeTLS13CipherSuite sends a minimal RFC 8446 TLS 1.3 ClientHello offering only
// cipherSuiteID and inspects the server's ServerHello/HelloRetryRequest or Alert.
func probeTLS13CipherSuite(
	ctx context.Context,
	address string,
	serverName string,
	cipherSuiteID uint16,
	opts Options,
) (model.ProbeStatus, string) {
	probeCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	conn, err := dialRaw(probeCtx, address, opts)
	if err != nil {
		return model.ProbeInconclusive, fmt.Sprintf("dial failed: %v", err)
	}
	defer conn.Close()

	if dl, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	clientHello, err := buildTLS13ClientHello(serverName, cipherSuiteID)
	if err != nil {
		return model.ProbeInconclusive, fmt.Sprintf("failed to build ClientHello: %v", err)
	}

	if _, err := conn.Write(clientHello); err != nil {
		return classifyRawProbeError(probeCtx, err), formatProbeError(ctx, false, err)
	}

	return readTLS13ServerResponse(ctx, probeCtx, conn, cipherSuiteID)
}

func buildTLS13ClientHello(serverName string, cipherSuiteID uint16) ([]byte, error) {
	var randomBytes [32]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return nil, fmt.Errorf("generate random: %w", err)
	}

	// 32-byte legacy_session_id for RFC 8446 Appendix D.4 middlebox compatibility.
	var sessionID [32]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		return nil, fmt.Errorf("generate session id: %w", err)
	}

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key share: %w", err)
	}
	pubKeyBytes := privKey.PublicKey().Bytes()

	var exts bytes.Buffer

	// 1. server_name (SNI) when target is not an IP address.
	if serverName != "" {
		var sniData bytes.Buffer
		// ServerNameList length = 1 (type) + 2 (len) + len(serverName)
		appendUint16(&sniData, uint16(3+len(serverName)))
		sniData.WriteByte(0x00) // host_name
		appendUint16(&sniData, uint16(len(serverName)))
		sniData.WriteString(serverName)
		appendExtension(&exts, tlsExtServerName, sniData.Bytes())
	}

	// 2. supported_versions = [TLS 1.3 (0x0304)]
	appendExtension(&exts, tlsExtSupportedVersions, []byte{0x02, 0x03, 0x04})

	// 3. supported_groups = [x25519, secp256r1, secp384r1, secp521r1]
	var groupsData bytes.Buffer
	appendUint16(&groupsData, 8)
	appendUint16(&groupsData, tlsNamedGroupX25519)
	appendUint16(&groupsData, tlsNamedGroupSecp256r1)
	appendUint16(&groupsData, tlsNamedGroupSecp384r1)
	appendUint16(&groupsData, tlsNamedGroupSecp521r1)
	appendExtension(&exts, tlsExtSupportedGroups, groupsData.Bytes())

	// 4. signature_algorithms
	sigAlgs := []uint16{
		0x0403, // ecdsa_secp256r1_sha256
		0x0503, // ecdsa_secp384r1_sha384
		0x0603, // ecdsa_secp521r1_sha512
		0x0807, // ed25519
		0x0804, // rsa_pss_rsae_sha256
		0x0805, // rsa_pss_rsae_sha384
		0x0806, // rsa_pss_rsae_sha512
		0x0401, // rsa_pkcs1_sha256
		0x0501, // rsa_pkcs1_sha384
		0x0601, // rsa_pkcs1_sha512
	}
	var sigData bytes.Buffer
	appendUint16(&sigData, uint16(len(sigAlgs)*2))
	for _, alg := range sigAlgs {
		appendUint16(&sigData, alg)
	}
	appendExtension(&exts, tlsExtSignatureAlgorithms, sigData.Bytes())

	// 5. key_share = [x25519(pubKeyBytes)]
	var keyShareData bytes.Buffer
	appendUint16(&keyShareData, uint16(4+len(pubKeyBytes)))
	appendUint16(&keyShareData, tlsNamedGroupX25519)
	appendUint16(&keyShareData, uint16(len(pubKeyBytes)))
	keyShareData.Write(pubKeyBytes)
	appendExtension(&exts, tlsExtKeyShare, keyShareData.Bytes())

	// Assemble ClientHello body.
	var body bytes.Buffer
	appendUint16(&body, tlsVersion12) // legacy_version
	body.Write(randomBytes[:])
	body.WriteByte(byte(len(sessionID)))
	body.Write(sessionID[:])
	appendUint16(&body, 2) // cipher_suites length (1 suite)
	appendUint16(&body, cipherSuiteID)
	body.Write([]byte{0x01, 0x00}) // legacy_compression_methods: [null]
	appendUint16(&body, uint16(exts.Len()))
	body.Write(exts.Bytes())

	// Wrap in Handshake message header.
	var hs bytes.Buffer
	hs.WriteByte(tlsHandshakeClientHello)
	hsLen := body.Len()
	hs.WriteByte(byte(hsLen >> 16))
	hs.WriteByte(byte(hsLen >> 8))
	hs.WriteByte(byte(hsLen))
	hs.Write(body.Bytes())

	// Wrap in TLS Record header.
	var rec bytes.Buffer
	rec.WriteByte(tlsRecordTypeHandshake)
	appendUint16(&rec, tlsVersion10) // legacy_record_version per RFC 8446
	appendUint16(&rec, uint16(hs.Len()))
	rec.Write(hs.Bytes())

	return rec.Bytes(), nil
}

func readTLS13ServerResponse(parentCtx, probeCtx context.Context, conn net.Conn, offeredSuite uint16) (model.ProbeStatus, string) {
	recType, payload, err := readTLSRecord(conn)
	if err != nil {
		return classifyRawProbeError(probeCtx, err), formatProbeError(parentCtx, false, err)
	}

	switch recType {
	case tlsRecordTypeAlert:
		if len(payload) < 2 {
			return model.ProbeInconclusive, "truncated TLS alert record"
		}
		desc := payload[1]
		return model.ProbeUnsupported, fmt.Sprintf("TLS alert: %s (%d)", tlsAlertName(desc), desc)

	case tlsRecordTypeHandshake:
		if len(payload) < 4 {
			return model.ProbeInconclusive, "truncated TLS handshake header"
		}
		msgType := payload[0]
		if msgType != tlsHandshakeServerHello {
			return model.ProbeInconclusive, fmt.Sprintf("unexpected handshake message type 0x%02x", msgType)
		}
		msgLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
		if msgLen < 38 || msgLen > maxServerHelloAssembly {
			return model.ProbeInconclusive, fmt.Sprintf("invalid ServerHello length %d", msgLen)
		}

		// Accumulate additional handshake records if the ServerHello was fragmented.
		hsData := append([]byte(nil), payload[4:]...)
		for len(hsData) < msgLen {
			nextType, nextPayload, err := readTLSRecord(conn)
			if err != nil {
				return classifyRawProbeError(probeCtx, err), formatProbeError(parentCtx, false, err)
			}
			if nextType == tlsRecordTypeAlert && len(nextPayload) >= 2 {
				desc := nextPayload[1]
				return model.ProbeUnsupported, fmt.Sprintf("TLS alert: %s (%d)", tlsAlertName(desc), desc)
			}
			if nextType != tlsRecordTypeHandshake {
				return model.ProbeInconclusive, fmt.Sprintf("unexpected TLS record type 0x%02x during ServerHello", nextType)
			}
			hsData = append(hsData, nextPayload...)
			if len(hsData) > maxServerHelloAssembly {
				return model.ProbeInconclusive, "ServerHello exceeded maximum size"
			}
		}

		return parseServerHello(hsData[:msgLen], offeredSuite)

	default:
		return model.ProbeInconclusive, fmt.Sprintf("unexpected TLS record type 0x%02x", recType)
	}
}

func readTLSRecord(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	recType := hdr[0]
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen == 0 || recLen > maxTLSRecordPayload {
		return 0, nil, fmt.Errorf("invalid TLS record length %d", recLen)
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return recType, payload, nil
}

func parseServerHello(body []byte, offeredSuite uint16) (model.ProbeStatus, string) {
	// legacy_version (2) + random (32) + session_id_len (1)
	if len(body) < 35 {
		return model.ProbeInconclusive, "truncated ServerHello body"
	}

	isHRR := bytes.Equal(body[2:34], helloRetryRequestRandom)
	_ = isHRR // Both ServerHello and HelloRetryRequest carry the selected cipher suite.

	pos := 34
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+3 > len(body) {
		return model.ProbeInconclusive, "truncated ServerHello session ID or cipher suite"
	}
	pos += sidLen

	selectedSuite := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2
	// legacy_compression_method (1 byte)
	pos++

	if selectedSuite != offeredSuite {
		return model.ProbeUnsupported, fmt.Sprintf("server selected cipher suite 0x%04x instead of 0x%04x", selectedSuite, offeredSuite)
	}

	// Verify supported_versions extension indicates TLS 1.3 (0x0304).
	if pos+2 > len(body) {
		return model.ProbeUnsupported, "ServerHello missing extensions (not TLS 1.3)"
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(body) {
		return model.ProbeInconclusive, "truncated ServerHello extensions"
	}

	extEnd := pos + extTotalLen
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return model.ProbeInconclusive, "truncated ServerHello extension entry"
		}
		if extType == tlsExtSupportedVersions {
			if extLen != 2 {
				return model.ProbeInconclusive, "malformed supported_versions extension in ServerHello"
			}
			ver := binary.BigEndian.Uint16(body[pos : pos+2])
			if ver == tlsVersion13 {
				return model.ProbeSupported, ""
			}
			return model.ProbeUnsupported, fmt.Sprintf("server selected TLS version 0x%04x instead of TLS 1.3", ver)
		}
		pos += extLen
	}

	return model.ProbeUnsupported, "ServerHello did not negotiate TLS 1.3 supported_versions"
}

func classifyRawProbeError(ctx context.Context, err error) model.ProbeStatus {
	if err == nil {
		return model.ProbeSupported
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return model.ProbeInconclusive
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return model.ProbeInconclusive
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isConnReset(err) || errors.Is(err, syscall.ECONNABORTED) {
		return model.ProbeUnsupported
	}
	return model.ProbeInconclusive
}

func appendUint16(buf *bytes.Buffer, v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	buf.Write(b[:])
}

func appendExtension(buf *bytes.Buffer, extType uint16, data []byte) {
	appendUint16(buf, extType)
	appendUint16(buf, uint16(len(data)))
	buf.Write(data)
}

func tlsAlertName(code byte) string {
	switch code {
	case 0:
		return "close_notify"
	case 10:
		return "unexpected_message"
	case 20:
		return "bad_record_mac"
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 50:
		return "decode_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 109:
		return "missing_extension"
	case 110:
		return "unsupported_extension"
	case 112:
		return "unrecognized_name"
	default:
		return "alert"
	}
}
