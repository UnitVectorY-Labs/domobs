---
layout: default
title: Post-Quantum & CNSA 2.0
nav_order: 6
permalink: /pqc
---

# Post-Quantum & CNSA 2.0 Readiness (`domobs pqc`)
{: .no_toc }

## Table of Contents
{: .no_toc .text-delta }

- TOC
{:toc}

---

`domobs pqc` combines active TLS capability probing with X.509 certificate chain analysis to assess post-quantum cryptography (PQC) readiness and evaluate remotely observable NSA CNSA 2.0 technical criteria.

```bash
domobs pqc example.com
domobs pqc example.com --json
domobs pqc --offline --no-aia example.com
```

## Separating PQC Readiness Dimensions

Post-quantum readiness in TLS is not a single boolean. A server that negotiates `X25519MLKEM768` protects session confidentiality against **harvest-now-decrypt-later (HNDL)** attacks, but if its certificate chain still uses RSA or ECDSA, server authentication is **not** yet quantum-resistant.

`domobs pqc` evaluates three dimensions independently and renders them in a **Post-Quantum Readiness** scorecard table (with TTY-aware color and `✓`/`~`/`✗` status symbols, disableable via `--no-color` or `NO_COLOR`), followed by the **CNSA 2.0 Assessment** table and **Findings**:

### 1. TLS Key Establishment (`key_establishment`)

Evaluates probed TLS key exchange groups and assigns one of five statuses:

| Status | Meaning |
|---|---|
| `pure_pq` | At least one pure post-quantum group (e.g., `ML-KEM-1024`) is supported |
| `hybrid_pq` | At least one standardized hybrid PQ group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) is supported, but no pure PQ group |
| `experimental_pq` | Only draft/experimental PQ key exchange (e.g., `X25519Kyber768Draft00`) was observed |
| `classical_only` | Only classical key exchange (`X25519`, `P-256`, `P-384`, `P-521`, etc.) was accepted |
| `inconclusive` | All PQ key exchange probes were inconclusive or TLS probe results were unavailable |

### 2. TLS Server Authentication (`authentication`)

Evaluates the leaf certificate's public key and signature algorithm to determine `quantum_resistant` (`true` only when **both** the leaf public key and leaf signature use post-quantum algorithms).

{: .note }
Go's `crypto/tls.ConnectionState` does not independently expose the TLS 1.3 `CertificateVerify` handshake signature scheme. `domobs` therefore derives server authentication readiness from the observed X.509 leaf certificate public key and signature algorithms.

### 3. X.509 Certificate Chain (`certificate_chain`)

Evaluates the leaf certificate plus unique intermediate and root CA certificates from the primary reconstructed path and presented chain, assigning a `status`:

| Status | Meaning |
|---|---|
| `pure_pq` | Every observed certificate in the chain uses post-quantum public keys and signatures |
| `partial_pq` | Some certificates (or one of key/signature on the leaf) use post-quantum algorithms while others remain classical |
| `classical_only` | All observed certificates use classical public-key cryptography (RSA, ECDSA, Ed25519, etc.) |
| `unable_to_determine` | No certificates were observed |

## Standards & Algorithm Classification

`internal/cryptoalg` maps observed TLS groups and X.509 certificate algorithms to standardized NIST post-quantum specifications and IANA TLS registries:

- **NIST FIPS 203 (ML-KEM)** — Key Encapsulation Mechanism:
  - Pure PQ TLS groups: `ML-KEM-1024` (NIST Category 5, CNSA 2.0 approved), `ML-KEM-768` (Category 3), `ML-KEM-512` (Category 1)
  - Hybrid PQ TLS groups (RFC 10024): `X25519MLKEM768` (Category 3), `SecP256r1MLKEM768` (Category 3), `SecP384r1MLKEM1024` (Category 5)
  - Experimental/deprecated draft: `X25519Kyber768Draft00` (`0x6399`)
- **NIST FIPS 204 (ML-DSA)** — Lattice-based Digital Signatures:
  - `ML-DSA-44` (`2.16.840.1.101.3.4.3.17`), `ML-DSA-65` (`2.16.840.1.101.3.4.3.18`), `ML-DSA-87` (`2.16.840.1.101.3.4.3.19`, NIST Category 5, CNSA 2.0 approved)
  - Detected natively via Go's `crypto/mldsa` / `crypto/x509` and via raw ASN.1 OID inspection fallback
- **NIST FIPS 205 (SLH-DSA)** — Stateless Hash-Based Digital Signatures:
  - All 12 parameter sets (`SLH-DSA-SHA2-128s` through `SLH-DSA-SHAKE-256f`, OIDs `2.16.840.1.101.3.4.3.20`–`31`), detected via raw ASN.1 signature and SPKI OID inspection

## CNSA 2.0 Assessment Methodology

`domobs pqc` includes an observable technical assessment referencing:

- **Policy source**: `NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) FAQ v2.2` (`2026-10`)
- **Profile reference**: `IETF draft-becker-cnsa2-tls-profile`

### Evaluated Criteria

| Criterion ID | Name | Requirement | `meets` (`✓ Meets`) | `partially_meets` (`~ Partial`) | `does_not_meet` (`✗ Fail`) |
|---|---|---|---|---|---|
| `cnsa2_tls_version` | Protocol | `TLS 1.3` | TLS 1.3 supported exclusively (no TLS 1.2 or earlier accepted) | TLS 1.3 supported alongside legacy versions (or legacy probes inconclusive) | TLS 1.3 unsupported |
| `cnsa2_symmetric_cipher` | Symmetric Cipher | `TLS_AES_256_GCM_SHA384` | `TLS_AES_256_GCM_SHA384` supported exclusively | `TLS_AES_256_GCM_SHA384` supported alongside other TLS 1.3 suites (or other probes inconclusive) | TLS 1.3 unsupported or `TLS_AES_256_GCM_SHA384` rejected |
| `cnsa2_key_exchange` | Key Exchange | `ML-KEM-1024` | `ML-KEM-1024` supported exclusively | `ML-KEM-1024` supported alongside non-CNSA-2.0 groups | `ML-KEM-1024` unsupported (including when only `X25519MLKEM768` or other hybrids are supported) |
| `cnsa2_leaf_signature` | Leaf Certificate | `ML-DSA-87` | Both leaf public key and leaf signature use `ML-DSA-87` | Only one of leaf public key or signature uses `ML-DSA-87` | Neither uses `ML-DSA-87` |
| `cnsa2_chain_signatures` | CA Chain | `ML-DSA-87` | All observed intermediate and root CA certificates use `ML-DSA-87` | Some observed CA certificates use `ML-DSA-87` | No observed CA certificates use `ML-DSA-87` |

When an underlying probe is inconclusive or no certificates were observed, the affected criterion is assigned `unable_to_determine` (`? Unknown`; the schema also defines `not_applicable` / `- N/A`).

### Evaluation Assumptions

The CNSA 2.0 assessment applies the following technical assumptions:

1. Evaluation is strictly limited to remotely observable TLS handshake parameters and X.509 certificate metadata.
2. Hybrid ML-KEM-768 key exchange groups (such as `X25519MLKEM768`) do **not** satisfy strict CNSA 2.0 Category 5 (`ML-KEM-1024`) requirements.
3. The TLS 1.3 `CertificateVerify` handshake signature scheme is inferred from the observed leaf certificate public key algorithm because Go's `crypto/tls` does not expose it independently.

### Why Remote Observation Is Not Formal Compliance Certification

{: .warning }
`domobs pqc` evaluates **observable technical criteria only** and does **NOT** constitute formal CNSA 2.0 compliance certification.

A remote TLS observer cannot verify:

- **FIPS-validated cryptographic modules** (e.g., FIPS 140-3 validation status of the server's TLS library or HSM)
- **Internal key lifecycle and management** (key generation entropy, storage protection, rotation policies, or back-end encryption)
- **Organizational policy controls and transition timelines** (CNSA 2.0 timelines vary by system category — for example, web browsers, web servers, and cloud services target supporting and preferring CNSA 2.0 algorithms by 2025 and exclusive use by 2033)
- **Public WebPKI constraints** (publicly trusted WebPKI CAs are still transitioning toward standardized ML-DSA certificates, so public internet endpoints will generally show classical certificate chains today)

## PQC Findings

| Finding ID | Severity | Status | Trigger |
|---|---|---|---|
| `PQC_HYBRID_KEX_ONLY` | `info` | `confirmed` | Hybrid PQ key exchange is supported, but server authentication remains classical |
| `PQC_NO_PQ_KEX` | `medium` | `confirmed` | Only classical key exchange was accepted (vulnerable to harvest-now-decrypt-later) |
| `PQC_CLASSICAL_CERT_CHAIN` | `info` | `confirmed` | All observed certificates in the chain use classical cryptography |
| `PQC_CNSA2_GAP` | `low` / `info` | `confirmed` | One or more CNSA 2.0 criteria are `does_not_meet` (`low`) or `partially_meets` (`info`) |
| `PQC_INCONCLUSIVE_PROBES` | `info` | `inconclusive` | One or more underlying probes affecting the PQC or CNSA 2.0 assessment were inconclusive |
