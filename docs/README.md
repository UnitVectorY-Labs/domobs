---
layout: default
title: domobs
nav_order: 1
permalink: /
---

# domobs

Inspect TLS capabilities, X.509 certificate chains, and post-quantum readiness for a domain.

**domobs** (Domain Observer) is a command-line tool written in Go for observing externally visible cryptographic and certificate posture on remote TLS endpoints. It separates raw network observation from offline analysis and presentation, producing both scannable terminal reports and deterministic structured JSON.

## Motivation

Understanding how a domain or TLS endpoint behaves on the public internet usually requires piecing together multiple tools: checking negotiated parameters vs. supported capabilities, chasing missing intermediate certificates, distinguishing cross-signed trust paths, and mapping observed algorithms against post-quantum standards (NIST FIPS 203/204/205) and transition policies (NSA CNSA 2.0).

**domobs** consolidates these checks into three focused observation commands (`tls`, `cert`, and `pqc`) with explicit handling of uncertainty (`inconclusive` vs. `unsupported`), clear separation between what a server sends and what a client reconstructs, and candid documentation of what can and cannot be observed remotely.

## Observation Capabilities

- **`domobs tls`** — Performs a baseline negotiated TLS handshake followed by bounded active capability probes for protocol versions (TLS 1.0–1.3), classical and post-quantum key exchange groups, TLS 1.3 cipher suites (using minimal raw RFC 8446 `ClientHello` probes), and TLS 1.2 modern and grouped weak/deprecated cipher suites. See [TLS Probing](TLS.md).
- **`domobs cert`** — Retrieves the server's presented X.509 certificate chain and reconstructs all candidate trust paths up to self-signed roots using cached Mozilla CCADB root and intermediate bundles, the OS system trust store, and SSRF-protected AIA (`caIssuers`) fetching. Detects cross-signed paths, missing intermediates, chain ordering issues, and weak keys or signatures. See [Certificate Chains](CERT.md).
- **`domobs pqc`** — Combines TLS and certificate chain observations to evaluate post-quantum readiness across three independent dimensions: key establishment, server authentication, and the X.509 certificate chain. Includes an observable technical assessment against NSA CNSA 2.0 criteria. See [Post-Quantum & CNSA 2.0](PQC.md).

## Non-Goals

**domobs** is deliberately scoped as an external observation tool. It is **not**:

- **A compliance certification tool** — Remote observation cannot verify FIPS-validated cryptographic modules, internal key management, HSM controls, or organizational governance.
- **A vulnerability scanner or exploit framework** — Probes are polite, bounded, and read-only; `domobs` does not perform fuzzing, brute-force cipher enumeration of every historical IANA code point, or active exploitation.
- **A network port scanner or mass internet crawler** — Each invocation targets a single domain, host, IP, or URL with a configurable per-connection timeout and a polite inter-probe delay.
- **A certificate revocation checker (currently)** — `domobs` extracts OCSP responder and CRL distribution point URLs from certificates, but does not query live OCSP or CRL endpoints.

## Documentation Guide

| Page | Description |
|---|---|
| [Installation](INSTALL.md) | Installing via `go install`, pre-built GitHub Releases binaries, or building from source |
| [Usage](USAGE.md) | Subcommands, flags, target parsing rules, human vs. JSON output, and exit codes |
| [TLS Probing](TLS.md) | Baseline vs. active probing methodology, supported groups/ciphers, findings, and limitations |
| [Certificate Chains](CERT.md) | Presented vs. reconstructed chains, Mozilla CCADB bundles, caching, SSRF-safe AIA, and findings |
| [Post-Quantum & CNSA 2.0](PQC.md) | PQC readiness dimensions, NIST FIPS 203/204/205 mapping, and CNSA 2.0 technical criteria |
| [JSON Output](JSON.md) | JSON schema reference for `tls`, `cert`, and `pqc` reports plus `jq` examples |
| [Architecture](ARCHITECTURE.md) | Collection/Analysis/Presentation layers, package layout, standards, roadmap, and testing |
