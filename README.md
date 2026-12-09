[![GitHub release](https://img.shields.io/github/release/UnitVectorY-Labs/domobs.svg)](https://github.com/UnitVectorY-Labs/domobs/releases/latest) [![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT) [![Active](https://img.shields.io/badge/Status-Active-green)](https://guide.unitvectorylabs.com/bestpractices/status/#active) 

# domobs

Inspect TLS capabilities, X.509 certificate chains, and post-quantum readiness for a domain.

## Why domobs?

Inspecting a remote endpoint's TLS posture, certificate trust paths, and post-quantum readiness often requires stitching together `openssl s_client`, custom scripts, CA bundle lookups, and manual standard cross-referencing. **domobs** is a focused, single-binary command-line tool that actively observes remote TLS endpoints and produces clear, reproducible human-readable and structured JSON reports.

## Key Features

- **TLS capability probing (`domobs tls`)** — separates the default negotiated handshake from bounded active probes for protocol versions (TLS 1.0–1.3), classical and post-quantum key exchange groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `ML-KEM-1024`, `X25519`, `P-256`, `P-384`, `P-521`), TLS 1.3 cipher suites via raw ClientHello, and TLS 1.2 modern and grouped weak/deprecated cipher suites
- **X.509 certificate chain inspection (`domobs cert`)** — separates the exact server-presented chain from reconstructed trust paths built against cached Mozilla CCADB roots/intermediates, OS system roots, and safe SSRF-protected AIA issuer fetching, with cross-signed path detection and optional `--pem` output
- **Post-quantum & CNSA 2.0 readiness (`domobs pqc`)** — evaluates key establishment, server authentication, and certificate chain algorithms against NIST FIPS 203/204/205 and observable NSA CNSA 2.0 technical criteria (FAQ v2.2 + `draft-becker-cnsa2-tls-profile`) while clearly distinguishing remote observation from formal compliance certification
- **Flexible target parsing** — accepts bare domains, subdomains, internationalized domain names (IDNs), `host:port`, IPv4/IPv6 literals, and `http://`, `https://`, or `tls://` URLs
- **Human-readable & JSON output** — clean plain-text terminal output by default and deterministic, 2-space indented `--json` output for CI pipelines and scripting

## Installation

Install directly using Go:

```bash
go install github.com/UnitVectorY-Labs/domobs@latest
```

Or download pre-built binaries for your platform from the [GitHub Releases](https://github.com/UnitVectorY-Labs/domobs/releases) page. See [Installation](docs/INSTALL.md) for building from source and verification steps.

## Quick Start

```bash
# Probe TLS versions, key exchange groups, and cipher suites
domobs tls example.com

# Inspect presented and reconstructed X.509 certificate chains
domobs cert https://example.com:443/

# Assess post-quantum and CNSA 2.0 readiness as JSON
domobs pqc example.com --json
```

## Documentation

Full documentation is published at [domobs.unitvectorylabs.com](https://domobs.unitvectorylabs.com/) and is also available in the `docs/` directory:

- [Overview](docs/README.md) — project vision, motivation, non-goals, and capabilities
- [Installation](docs/INSTALL.md) — `go install`, pre-built binaries, and building from source
- [Usage](docs/USAGE.md) — subcommands, flags, target parsing, output formats, and exit codes
- [TLS Probing](docs/TLS.md) — handshake observation, active probing methodology, findings, and limitations
- [Certificate Chains](docs/CERT.md) — presented vs reconstructed chains, Mozilla CCADB bundles, caching, and safe AIA fetching
- [Post-Quantum & CNSA 2.0](docs/PQC.md) — FIPS 203/204/205 classification and CNSA 2.0 assessment methodology
- [JSON Output](docs/JSON.md) — structured JSON schemas and `jq` scripting examples
- [Architecture](docs/ARCHITECTURE.md) — internal design, package map, standards references, roadmap, and development guide
