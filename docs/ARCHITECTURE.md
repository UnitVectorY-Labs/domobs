---
layout: default
title: Architecture
nav_order: 8
permalink: /architecture
---

# Architecture & Development
{: .no_toc }

## Table of Contents
{: .no_toc .text-delta }

- TOC
{:toc}

---

## Layered Design

`domobs` is structured around a strict three-layer separation — **Collection**, **Analysis**, and **Presentation** — so that cryptographic classification, chain reconstruction, and readiness scoring remain pure, deterministic, and fully unit-testable without network access.

```mermaid
flowchart LR
    CLI["main.go (CLI & Target Parsing)"] --> TLSProbe["internal/tlsprobe (Collection)"]
    CLI --> CertBundle["internal/certbundle (Collection & Cache)"]

    TLSProbe --> TLSAnalysis["internal/tlsanalysis (Pure Analysis)"]
    TLSProbe --> CertAnalysis["internal/certanalysis (Pure Analysis)"]
    CertBundle --> CertAnalysis

    TLSProbe --> PQCAnalysis["internal/pqcanalysis (Pure Analysis)"]
    CertAnalysis --> PQCAnalysis

    TLSAnalysis --> Output["internal/output (Human & JSON)"]
    CertAnalysis --> Output
    PQCAnalysis --> Output
```

- **Collection (`internal/tlsprobe`, `internal/certbundle`)**: Performs all network I/O, TCP/TLS dialing, raw TLS 1.3 `ClientHello` probing, Mozilla CCADB bundle downloads/caching, and SSRF-protected AIA HTTP fetches.
- **Analysis (`internal/tlsanalysis`, `internal/certanalysis`, `internal/pqcanalysis`)**: Pure evaluation logic operating on in-memory structs and injected callbacks. Produces structured reports with stable finding IDs, explicit limitations, and deterministic ordering.
- **Presentation (`internal/output`)**: Renders reports either as clean plain-text Unix output (`FormatTLS`, `FormatCert`, `FormatPQC`) or 2-space indented JSON (`WriteJSON`).

## Package Map

| Package | Responsibility |
|---|---|
| `main.go` | Subcommand dispatch (`tls`, `cert`, `pqc`, `version`, `help`), flag parsing with flexible flag ordering (`reorderArgs`), signal handling (`SIGINT`/`SIGTERM`), and exit codes (`0`, `1`, `2`) |
| `internal/target` | Parses and normalizes bare domains, FQDNs, IDNs (Punycode via `golang.org/x/net/idna`), `host:port`, IPv4/IPv6 literals, and `http`/`https`/`tls` URLs |
| `internal/model` | Shared types: `ObservationMeta`, `Finding`, `Severity`, `FindingStatus`, `ProbeStatus`, and `CriterionStatus` |
| `internal/cryptoalg` | Classification of TLS versions, cipher suites, `NamedGroup` curves (classical, hybrid PQ, pure PQ, experimental), and X.509 public keys and signature algorithms (including FIPS 203/204/205 OIDs and CNSA 2.0 flags) |
| `internal/certutil` | Normalized X.509 metadata extraction (`CertRecord`), PEM encoding, and cryptographic signature verification helpers |
| `internal/tlsprobe` | Baseline TLS handshake, bounded version/group/cipher probing, and minimal raw RFC 8446 TLS 1.3 `ClientHello` cipher probing (`tls13_raw.go`) |
| `internal/tlsanalysis` | Pure offline aggregation of TLS capabilities and generation of `TLS_*` findings |
| `internal/certbundle` | Mozilla CCADB root PEM and intermediate CSV downloading, 7-day atomic disk caching, OS system root pool loading, and SSRF-hardened AIA fetching |
| `internal/certanalysis` | DFS candidate chain reconstruction, cross-signed certificate grouping, Mozilla/System/presented-only trust validation, and `CERT_*` finding generation |
| `internal/pqcanalysis` | Post-quantum key establishment, authentication, and certificate chain assessment plus NSA CNSA 2.0 technical criteria evaluation and `PQC_*` findings |
| `internal/output` | Plain-text human formatter (`human.go`) and JSON encoder (`json.go`) |

## Key Design Decisions

- **Minimal dependencies**: `domobs` relies almost exclusively on the Go standard library (`crypto/tls`, `crypto/x509`, `crypto/mldsa`, `encoding/asn1`, `net/http`) with `golang.org/x/net/idna` as the sole direct external dependency for IDN normalization.
- **Polite, bounded probing**: Active TLS probes use a `50ms` inter-probe delay and test a targeted set of protocol versions, key exchange groups, and cipher suites rather than exhaustive brute-force scans.
- **Raw TLS 1.3 `ClientHello` for cipher suites**: Implemented directly in `internal/tlsprobe/tls13_raw.go` because Go's `crypto/tls` intentionally omits user-configurable TLS 1.3 cipher suite selection.
- **Strict separation of presented vs. reconstructed chains**: Prevents missing-intermediate misconfigurations from being hidden by client-side AIA chasing or cached CA bundles.
- **Explicit uncertainty**: Distinguishes `unsupported` from `inconclusive` probes and `does_not_meet` from `unable_to_determine` criteria instead of silently dropping errors.

## Cryptographic Standards & References

- **RFC 8446** — The Transport Layer Security (TLS) Protocol Version 1.3
- **RFC 8996** — Deprecating TLS 1.0 and TLS 1.1
- **RFC 10024** — Hybrid Post-Quantum Key Exchange in TLS 1.3 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)
- **NIST FIPS 203** — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)
- **NIST FIPS 204** — Module-Lattice-Based Digital Signature Standard (ML-DSA)
- **NIST FIPS 205** — Stateless Hash-Based Digital Signature Standard (SLH-DSA)
- **NSA CNSA 2.0 FAQ v2.2 (October 2026)** — Commercial National Security Algorithm Suite 2.0
- **IETF `draft-becker-cnsa2-tls-profile`** — CNSA 2.0 TLS 1.3 Profile
- **Mozilla CCADB** — Common CA Database included roots and public intermediate certificates

## Known Limitations

- **SSLv2 / SSLv3**: Not probed (unsupported by Go `crypto/tls`).
- **TLS 1.3 `CertificateVerify` signature scheme**: Not exposed independently by Go `crypto/tls.ConnectionState`; authentication algorithms are inferred from the leaf X.509 certificate.
- **Revocation checking**: OCSP and CRL URLs are extracted from certificates, but live OCSP stapling/responder queries and CRL downloads are not yet performed.
- **TLS 1.2 cipher coverage**: Probes 6 representative modern AEAD ECDHE suites plus a single grouped weak/deprecated probe rather than every IANA cipher suite.
- **Remote-only CNSA 2.0 visibility**: Cannot verify FIPS module validation, internal key management, or organizational compliance controls.

## Future Directions

The layered `ObservationMeta` and subcommand architecture is designed to accommodate additional domain observation commands in future releases, including:

- **`dns`** — DNS record and DNSSEC posture observation
- **`caa`** — Certification Authority Authorization (CAA) record inspection
- **`jwks`** — JSON Web Key Set (`/.well-known/jwks.json`) discovery and cryptographic inspection
- **`well-known`** — Security and identity metadata inspection under `/.well-known/` (such as `security.txt`, OpenID configuration, and OAuth metadata)

## Development & Testing

### Running Tests and Checks

```bash
# Build all packages
just build

# Run the full test suite (clears test cache first)
just test

# Run tests with the Go race detector
go test -race ./...

# Run static analysis
go vet ./...
```

All unit and integration tests run offline using local loopback TLS servers (`crypto/tls` + synthetic X.509 hierarchies) and in-memory HTTP test servers — no external internet access is required to run `go test ./...`.

### Previewing Documentation Locally

To preview the Jekyll documentation site locally on `http://127.0.0.1:4000`:

```bash
just docs-serve
```
