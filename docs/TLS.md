---
layout: default
title: TLS Probing
nav_order: 4
permalink: /tls
---

# TLS Probing (`domobs tls`)
{: .no_toc }

## Table of Contents
{: .no_toc .text-delta }

- TOC
{:toc}

---

`domobs tls` observes how a remote TLS endpoint behaves during a default handshake and runs a bounded set of active capability probes to determine supported protocol versions, key exchange groups, and cipher suites.

```bash
domobs tls example.com
domobs tls --timeout 5s --json example.com:8443
```

## Probing Methodology

`domobs tls` deliberately separates **what the server negotiates by default** from **what the server accepts when actively probed**. After the baseline handshake resolves and connects to the target endpoint, subsequent capability probes pin to that same resolved peer IP address and run with bounded concurrency (up to 4 concurrent connections with a polite `50ms` delay between probes) so results remain fast and consistent even against multi-IP or load-balanced endpoints.

### 1. Baseline Negotiated Handshake

The first connection opens a standard Go `crypto/tls` handshake with:

- **Versions**: TLS 1.0 through TLS 1.3
- **ALPN (`NextProtos`)**: `h2`, `http/1.1`
- **Key exchange group preferences** (in order):
  1. `X25519MLKEM768` (hybrid PQ)
  2. `SecP256r1MLKEM768` (hybrid PQ)
  3. `SecP384r1MLKEM1024` (hybrid PQ)
  4. `ML-KEM-1024` (pure PQ)
  5. `X25519`, `P-256`, `P-384`, `P-521` (classical)
- **Certificate verification**: skipped during probing (`InsecureSkipVerify: true`) so expired, self-signed, or misconfigured endpoints can still be inspected. Full certificate validation is performed by [`domobs cert`](CERT.md).

From this baseline handshake, `domobs` records the negotiated version, cipher suite, key exchange group, whether a `HelloRetryRequest` occurred, negotiated ALPN protocol, peer IP address, peer certificate count, and cryptographic summaries of the peer certificate chain.

### 2. Protocol Version Probing

`domobs` probes four protocol versions individually (skipping the version already confirmed by the baseline handshake):

- **TLS 1.3** (`0x0304`)
- **TLS 1.2** (`0x0303`)
- **TLS 1.1** (`0x0302`) — marked `deprecated` and `insecure` (RFC 8996)
- **TLS 1.0** (`0x0301`) — marked `deprecated` and `insecure` (RFC 8996)

For TLS 1.0–1.2 probes, `domobs` offers all cipher suites supported by Go's `crypto/tls` (including `tls.InsecureCipherSuites()`) for that version so legacy servers are accurately detected.

### 3. Key Exchange Group Probing

`domobs` probes classical and post-quantum `NamedGroup` values individually (skipping the group already negotiated in the baseline handshake):

| Group | IANA Name | Category | Standard | CNSA 2.0 |
|---|---|---|---|---|
| `X25519MLKEM768` | `X25519MLKEM768` | `hybrid_pq` | RFC 10024 / FIPS 203 | No |
| `SecP256r1MLKEM768` | `SecP256r1MLKEM768` | `hybrid_pq` | RFC 10024 / FIPS 203 | No |
| `SecP384r1MLKEM1024` | `SecP384r1MLKEM1024` | `hybrid_pq` | RFC 10024 / FIPS 203 | No |
| `ML-KEM-1024` | `MLKEM1024` | `pure_pq` | FIPS 203 | Yes |
| `X25519` | `x25519` | `classical` | RFC 7748 | No |
| `P-256` | `secp256r1` | `classical` | FIPS 186-5 | No |
| `P-384` | `secp384r1` | `classical` | FIPS 186-5 | No |
| `P-521` | `secp521r1` | `classical` | FIPS 186-5 | No |

- When **TLS 1.3 is supported**, all 8 groups are probed under TLS 1.3, and `hello_retry_request` is recorded per group.
- When **TLS 1.3 is not supported**, the 4 post-quantum groups are marked `unsupported` (TLS 1.3 is required for standardized PQ key exchange). If TLS 1.2 is supported, the 4 classical ECDHE groups are probed under TLS 1.2.

### 4. TLS 1.3 Cipher Suite Probing (Raw `ClientHello`)

Go's `crypto/tls` package intentionally does not allow callers to restrict TLS 1.3 cipher suites via `tls.Config.CipherSuites`. To accurately test individual TLS 1.3 cipher suite support (including `TLS_AES_256_GCM_SHA384` for CNSA 2.0 assessment), `domobs` implements a minimal raw RFC 8446 `ClientHello` prober in `internal/tlsprobe/tls13_raw.go`.

When TLS 1.3 is supported, `domobs` probes each of the three standard TLS 1.3 suites (skipping the baseline negotiated suite):

- `TLS_AES_128_GCM_SHA256` (`0x1301`)
- `TLS_AES_256_GCM_SHA384` (`0x1302`) — CNSA 2.0 approved
- `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)

Each raw probe sends a standards-compliant TLS 1.3 `ClientHello` offering only that single cipher suite (with a 32-byte `legacy_session_id` for middlebox compatibility, SNI when targeting a hostname, `supported_versions=[TLS 1.3]`, `supported_groups=[x25519, secp256r1, secp384r1]`, `signature_algorithms`, and an ephemeral X25519 `key_share`). `domobs` then reads the server's `ServerHello` / `HelloRetryRequest` (reassembling fragmented handshake records up to 64 KiB) or `Alert` record to confirm whether the suite was accepted or rejected.

### 5. TLS 1.2 Cipher Suite Probing

When TLS 1.2 is supported, `domobs` runs a bounded set of probes rather than enumerating every historical IANA cipher suite:

1. **Six representative modern AEAD ECDHE suites** (probed individually, skipping the baseline negotiated suite if it matches):
   - `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`
   - `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`
   - `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`
   - `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
   - `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`
   - `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
2. **Baseline suite capture**: If the baseline handshake negotiated a TLS 1.2 suite outside those six, it is still recorded.
3. **Single grouped weak/deprecated probe**: Unless the baseline already negotiated a weak suite, `domobs` sends one grouped TLS 1.2 probe offering all weak or insecure TLS 1.2 cipher suites known to Go `crypto/tls` (such as RC4, 3DES, CBC-mode suites, SHA-1 MAC suites, and static RSA suites). If the server accepts any of them, the selected weak suite is reported.

## Probe Status Classification

Every capability probe produces one of three statuses:

| Status | Meaning |
|---|---|
| `supported` | The server completed the handshake (or returned a matching TLS 1.3 `ServerHello` / `HelloRetryRequest`) with the probed capability |
| `unsupported` | The server rejected the probe with a TLS alert, connection reset/EOF, protocol mismatch, or `tls:` / `remote error:` handshake failure |
| `inconclusive` | TCP dial failed, the per-connection timeout expired, the context was canceled, or an unexpected I/O error prevented a definitive determination |

## TLS Findings

`internal/tlsanalysis` evaluates the collected probe results offline and emits findings with stable IDs:

| Finding ID | Severity | Status | Trigger |
|---|---|---|---|
| `TLS_DEPRECATED_PROTOCOL` | `high` | `confirmed` | TLS 1.0 or TLS 1.1 is supported (deprecated by RFC 8996) |
| `TLS_NO_TLS13` | `medium` | `confirmed` | TLS 1.3 probe returned `unsupported` |
| `TLS_WEAK_CIPHER_SUITE` | `medium` / `high` | `confirmed` | One or more weak (CBC, SHA-1 MAC, static RSA) or insecure (`high`: RC4, 3DES/DES, NULL/EXPORT/ANON, MD5) cipher suites were accepted |
| `TLS_NO_FORWARD_SECRECY` | `high` | `confirmed` | A supported or negotiated cipher suite lacks ephemeral forward secrecy (e.g., static RSA) |
| `TLS_PQ_KEX_SUPPORTED` | `info` | `confirmed` | At least one pure or hybrid post-quantum key exchange group is supported |
| `TLS_NO_PQ_KEX` | `info` | `confirmed` | No probed post-quantum key exchange groups were accepted (classical key exchange only) |
| `TLS_INCONCLUSIVE_PROBES` | `info` | `inconclusive` | One or more version, group, or cipher probes were inconclusive |

## Output Layout

Human-readable output uses TTY-aware ANSI color (disable with `--no-color` or `NO_COLOR`) and presents aligned tables with status checkmarks (`✓`, `✗`, `?`) and concise section takeaways:

- **Header**: Target address, pinned peer IP, and negotiated ALPN
- **Negotiated**: Baseline protocol, cipher suite, key exchange group, and leaf certificate algorithm summary
- **Protocols**: Supported/unsupported table for TLS 1.3 through TLS 1.0
- **Key Exchange**: Supported/unsupported table for pure PQ, hybrid PQ, and classical groups
- **Cipher Suites**: Supported (and any inconclusive) TLS 1.3 and TLS 1.2 cipher suites with AEAD, forward secrecy, CNSA 2.0, and weak/insecure indicators
- **Findings**: Severity-badged findings (`[HIGH]`, `[MEDIUM]`, `[LOW]`, `[INFO]`) with remediation guidance

## Limitations

- **No SSLv2 or SSLv3 probing**: Go's `crypto/tls` does not implement SSL 2.0 or SSL 3.0.
- **TLS 1.3 `CertificateVerify` signature scheme**: Go's `tls.ConnectionState` does not independently expose the handshake `CertificateVerify` signature scheme; `domobs` reports signature and public key algorithms from the X.509 certificate chain.
- **Bounded TLS 1.2 cipher enumeration**: `domobs` probes six representative modern AEAD ECDHE suites plus a single grouped weak/deprecated suite probe rather than testing every IANA TLS 1.2 cipher suite individually.
- **Load balancers and anycast**: Subsequent probes pin to the peer IP resolved during the baseline handshake to avoid DNS round-robin drift, though backend pools behind a single VIP or anycast address may still exhibit mixed behavior if nodes are not identically configured.
