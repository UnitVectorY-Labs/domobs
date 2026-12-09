---
layout: default
title: Certificate Chains
nav_order: 5
permalink: /cert
---

# Certificate Chains (`domobs cert`)
{: .no_toc }

## Table of Contents
{: .no_toc .text-delta }

- TOC
{:toc}

---

`domobs cert` connects to a TLS endpoint, captures the exact X.509 certificate chain presented by the server, reconstructs all candidate validation paths up to self-signed root CAs, evaluates trust against Mozilla and OS root stores, and reports structural and cryptographic findings.

```bash
domobs cert example.com
domobs cert --pem https://example.com:443/
domobs cert --offline --json example.com
```

## Presented Chain vs. Reconstructed Chains

A common source of confusion in TLS diagnostics is conflating what a server **actually sent** with what a client **reconstructed** using cached intermediates or Authority Information Access (AIA) fetching.

`domobs cert` keeps these strictly separate in both its aligned human-readable tables (with TTY-aware color and `✓`/`✗` status checkmarks, disableable via `--no-color` or `NO_COLOR`) and `--json` output:

1. **Trust**: A single-line status bar (`Valid`, `Hostname`, `Mozilla`, `System`, `Presented Chain`) with `✓`/`✗` indicators.
2. **Presented Chain**: An aligned table of every certificate received in the TLS handshake in exact server order (`#`, `ROLE`, `SUBJECT`, `ISSUER`, `KEY`, `SIGNATURE`, `EXPIRES`), followed by compact SANs, SHA-256 fingerprints, and optional PEM blocks (`--pem`).
3. **Reconstructed Paths**: All valid candidate paths from the leaf certificate upward to self-signed root CAs (or a missing-issuer marker when an issuer cannot be found), with `[Mozilla ✓/✗, System ✓/✗]` and `[cross-signed]` badges plus a concise takeaway line, built using:
   - Certificates presented by the server
   - Public Mozilla CCADB root and intermediate bundles
   - Safe AIA `caIssuers` fetches (when enabled and needed)

Each hop in a reconstructed path is annotated with its source (`[presented]` vs. external source name) and `[trusted]` anchor status when applicable. Bundle source details are omitted from normal output and only shown as a one-line warning if a bundle source fails to load.

Reconstructed paths are deterministically sorted with complete, trusted paths first, followed by Mozilla trust, System trust, fewest external intermediates, shortest chain length, and lexicographical SHA-256 hash order.

## Public Certificate Bundle Sources

To reconstruct missing intermediates and cross-signed paths and to validate against a consistent public WebPKI trust store, `domobs` loads three trust/candidate sources:

| Source Name | URL / Origin | Format | Max Size | Trusted Anchor |
|---|---|---|---|---|
| `mozilla-ccadb-roots` | `https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites` | PEM | 32 MiB | Yes |
| `mozilla-ccadb-intermediates` | `https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV` | CSV (`PEM Info` column) | 64 MiB | No |
| OS System Root Pool | `x509.SystemCertPool()` | OS store | — | Yes (validation only) |

{: .note }
Intermediate certificates loaded from the CCADB CSV are **never** marked as trusted anchors (`TrustedAnchor: false`); they are only used as candidate intermediates for cryptographic chain reconstruction.

## Local Disk Caching

Downloaded Mozilla CCADB bundles are cached on disk to keep repeated runs fast and polite to CCADB endpoints:

- **Default cache directory**: `<os.UserCacheDir()>/domobs/bundles/`
  - Linux: `$XDG_CACHE_HOME/domobs/bundles` or `~/.cache/domobs/bundles`
  - macOS: `~/Library/Caches/domobs/bundles`
  - Windows: `%LocalAppData%\domobs\bundles`
- **Cached files**: `mozilla-roots.pem` and `ccadb-intermediates.csv`
- **Cache TTL**: **7 days** (`168h`)
- **Atomic updates**: Downloads are written to a temporary file in the cache directory and atomically renamed into place.
- **Graceful degradation**: If a bundle download fails and a stale cached copy exists, `domobs` falls back to the cached copy and emits a one-line bundle source warning in human-readable output.

### Cache & Network Flags

| Flag | Behavior |
|---|---|
| `--cache-dir <dir>` | Store and read cached bundles from `<dir>` instead of the OS user cache directory |
| `--refresh-bundles` | Ignore the 7-day TTL and force re-downloading both Mozilla CCADB bundles |
| `--offline` | Never download bundles or perform AIA fetches; uses existing cached bundles (even if stale, with a warning) and the OS system root pool |
| `--no-aia` | Disable AIA issuer fetching while still allowing Mozilla CCADB bundle downloads/caching |

## Chain Reconstruction & Safe AIA Fetching

When reconstructing paths via depth-first search (bounded to a maximum chain depth of **10** and a maximum of **16** reconstructed paths, with per-branch cycle detection):

1. `domobs` looks up candidate issuers by **AKI -> SKI** first, then by **RawIssuer -> RawSubject**.
2. Every candidate parent is **cryptographically verified** against the child certificate's signature (`CheckSignature`).
3. Only if **no local or cached issuer** is found for a certificate — and AIA fetching is enabled (neither `--no-aia` nor `--offline` is set) — `domobs` follows the certificate's `caIssuers` AIA URLs (bounded to at most **5** AIA requests and depth **6**).

### SSRF Protections for AIA Fetching

Because AIA URLs come from untrusted remote certificates, `domobs` enforces strict SSRF defenses on every AIA HTTP request:

- **Allowed schemes**: `http` and `https` only (re-checked on every redirect).
- **Proxy disabled**: The AIA HTTP transport sets `Proxy: nil` so an environment HTTP proxy cannot bypass IP checks.
- **Redirect cap**: Maximum of **3** redirects.
- **Response size cap**: Maximum of **1 MiB** per AIA response (parsed as raw DER first, with PEM fallback).
- **DNS resolution & IP filtering**: Every direct IP literal and every DNS-resolved IP address is validated before dialing. Connections to loopback, RFC 1918 private networks, link-local unicast/multicast, multicast, unspecified (`0.0.0.0`, `::`), `0.0.0.0/8`, CGNAT (`100.64.0.0/10`), IETF/TEST-NET/benchmarking/reserved IPv4 ranges (`192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `240.0.0.0/4`), and IPv6 ULA (`fc00::/7`), discard (`100::/64`), and documentation (`2001:db8::/32`) ranges are blocked.
- **Never trusted as anchors**: AIA-fetched certificates always have `TrustedAnchor: false`.

## Chain Reconstruction vs. Trust Validation

Reconstructing a cryptographically valid path to a self-signed root does **not** imply public trust. `domobs` evaluates five distinct trust indicators in `trust`:

- **`valid`**: Whether all certificates in the presented chain are currently within their validity period.
- **`hostname_valid`**: Whether the leaf certificate's SANs match the target `ascii_host` (or IP address).
- **`presented_chain_trusted`**: Whether the leaf certificate validates against the Mozilla or OS system root store using **only** the intermediates sent by the server.
- **`mozilla_trusted`**: Whether the leaf certificate validates against the Mozilla CCADB root store using presented plus reconstructed intermediates.
- **`system_trusted`**: Whether the leaf certificate validates against the OS system root pool using presented plus reconstructed intermediates.

If `presented_chain_trusted` is `false` while `mozilla_trusted` or `system_trusted` is `true`, the server omitted a required intermediate certificate (`CERT_MISSING_INTERMEDIATE`).

## Certificate Findings

Each finding includes a `scope` (`presented_chain`, `reconstructed_chain`, or `both`) indicating where the issue was observed:

| Finding ID | Severity | Scope | Trigger |
|---|---|---|---|
| `CERT_EXPIRED` | `critical` (leaf) / `high` (CA) | varies | Certificate `NotAfter` is in the past |
| `CERT_NOT_YET_VALID` | `high` | varies | Certificate `NotBefore` is in the future |
| `CERT_EXPIRING_SOON` | `low` (leaf/interm) / `info` (root) | varies | Valid certificate expires within 30 days |
| `CERT_WEAK_SIGNATURE` | `high` | varies | Non-root certificate signed with MD2, MD5, SHA-1, or DSA |
| `CERT_WEAK_PUBLIC_KEY` | `high` | varies | Public key is RSA `< 2048` bits, ECDSA `< 256` bits, or DSA |
| `CERT_HOSTNAME_MISMATCH` | `high` | `both` | Leaf certificate does not match the target hostname or IP |
| `CERT_DUPLICATE` | `low` | `presented_chain` | Duplicate certificate appears in the server-presented chain |
| `CERT_UNNECESSARY_ROOT` | `info` | `presented_chain` | Self-signed root CA included in a multi-certificate presented chain (absence of a root is never flagged) |
| `CERT_INVALID_SIGNATURE` | `high` | `presented_chain` | Presented certificate's signature fails verification against the following certificate matching its issuer |
| `CERT_UNEXPECTED_ORDER` | `low` | `presented_chain` | Leaf is not first, or presented certificates are not ordered in direct signing order |
| `CERT_MISSING_INTERMEDIATE` | `high` | `presented_chain` | Trust validation fails with presented certs alone, but succeeds with reconstructed intermediates |
| `CERT_INCOMPLETE_PRESENTED_CHAIN` | `medium` | `presented_chain` | Presented chain does not reach a self-signed root or known trusted anchor |
| `CERT_UNTRUSTED_CHAIN` | `medium` / `high` | `both` | Neither Mozilla nor system root stores trust the chain (`medium` for self-signed leaf or complete private CA path; `high` otherwise) |
