---
layout: default
title: JSON Output
nav_order: 7
permalink: /json
---

# JSON Output (`--json`)
{: .no_toc }

## Table of Contents
{: .no_toc .text-delta }

- TOC
{:toc}

---

Every observation subcommand (`tls`, `cert`, and `pqc`) accepts `--json` to emit a single, 2-space indented JSON document to `stdout` with HTML escaping disabled.

## Common Envelope & Shared Types

All reports embed `model.ObservationMeta` at the top level and use a consistent `findings` array:

```json
{
  "observation_type": "tls | cert | pqc",
  "observed_at": "2026-12-09T12:00:00Z",
  "target": {
    "raw": "https://example.com:443/",
    "host": "example.com",
    "ascii_host": "example.com",
    "port": 443,
    "scheme": "https",
    "path": "/",
    "address": "example.com:443",
    "explicit_port": true,
    "is_url": true,
    "is_ip": false
  },
  "findings": [
    {
      "id": "TLS_PQ_KEX_SUPPORTED",
      "severity": "info",
      "status": "confirmed",
      "title": "Post-quantum or hybrid post-quantum key exchange supported",
      "explanation": "...",
      "evidence": ["X25519MLKEM768 (hybrid_pq) [negotiated]"],
      "remediation": "...",
      "scope": "tls"
    }
  ],
  "limitations": ["..."],
  "errors": ["..."]
}
```

### Shared Enum Values

- **`severity`**: `"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`
- **`finding.status`**: `"confirmed"`, `"inconclusive"`, `"not_applicable"`
- **`probe.status`** (`versions`, `key_exchange_groups`, `cipher_suites`): `"supported"`, `"unsupported"`, `"inconclusive"`
- **`cnsa2.criteria[].status`**: `"meets"`, `"partially_meets"`, `"does_not_meet"`, `"not_applicable"`, `"unable_to_determine"`

### Observations vs. Reconstructions vs. Findings

The JSON schema intentionally separates raw evidence from derived conclusions:

- **Direct observations**: `negotiated`, `versions`, `key_exchange_groups`, `cipher_suites`, `presented_chain`
- **Reconstructions & summaries**: `capabilities`, `reconstructed_paths`, `trust`, `key_establishment`, `authentication`, `certificate_chain`, `cnsa2`
- **Actionable findings**: `findings` (with stable `id`, `severity`, `status`, `evidence`, `remediation`, and `scope`)

## `domobs tls --json` Schema

Top-level fields (`observation_type: "tls"`):

| Field | Type | Description |
|---|---|---|
| `negotiated` | object | Default baseline handshake (`version`, `version_id`, `cipher_suite`, `cipher_suite_id`, `key_exchange`, `key_exchange_id`, `key_exchange_category`, `hello_retry_request`, `alpn`, `peer_ip`, `peer_cert_count`, `leaf_signature_algorithm`, `leaf_public_key_algorithm`) |
| `capabilities` | object | Aggregated summary (`supported_versions`, `supported_version_count`, `tls13_supported`, `deprecated_versions`, `supported_ciphers`, `supported_cipher_count`, `weak_ciphers`, `classical_groups`, `classical_group_count`, `hybrid_pq_groups`, `hybrid_pq_group_count`, `pure_pq_groups`, `pure_pq_group_count`, `pq_key_exchange_supported`) |
| `versions` | array | Per-version probe results (`version`, `version_id`, `status`, `negotiated`, `deprecated`, `insecure`, `error`) |
| `key_exchange_groups` | array | Per-group probe results (`id`, `name`, `iana_name`, `category`, `standard`, `post_quantum`, `cnsa2_approved`, `status`, `negotiated`, `hello_retry_request`, `error`) |
| `cipher_suites` | array | Per-suite probe results (`id`, `name`, `tls_version`, `aead`, `forward_secrecy`, `weak`, `insecure`, `cnsa2_approved`, `status`, `negotiated`, `error`) |
| `certificate_algorithms` | array | Per-certificate summary from the peer chain (`position`, `role`, `subject`, `signature_algorithm`, `signature_category`, `public_key_algorithm`, `public_key_parameters`, `public_key_category`) |
| `findings` | array | Structured `Finding` objects |
| `connection_count` | integer | Total TCP/TLS connections opened during probing |
| `limitations` | array | Explicit observation limitations |
| `errors` | array | Non-fatal errors collected during probing |

## `domobs cert --json` Schema

Top-level fields (`observation_type: "cert"`):

| Field | Type | Description |
|---|---|---|
| `presented_chain` | array | Exact server-presented certificates as `CertRecord` objects (includes `pem` when `--pem` is passed) |
| `reconstructed_paths` | array | Candidate validation paths (`path_index`, `complete`, `trusted_by_mozilla`, `trusted_by_system`, `uses_external_certs`, `has_cross_signed`, `certificates`, `missing_issuer`) |
| `trust` | object | Trust and hostname validation summary (`mozilla_trusted`, `mozilla_error`, `system_trusted`, `system_error`, `presented_chain_only_trusted`, `hostname_valid`, `hostname_error`) |
| `findings` | array | Structured `Finding` objects with `scope` (`presented_chain`, `reconstructed_chain`, or `both`) |
| `bundle_sources` | array | Status of Mozilla CCADB bundle loads (`name`, `url`, `cached`, `loaded_count`, `last_updated`, `error`) |
| `limitations` | array | Bundle warnings, AIA errors, path/AIA limits, or unavailable trust stores |
| `errors` | array | Errors such as an empty presented chain |

Each certificate record (`CertRecord`) includes `position`, `role`, `source`, `trusted_anchor`, `subject`, `subject_cn`, `issuer`, `issuer_cn`, `serial_number`, `sans`, `not_before`, `not_after`, `validity_status`, `days_until_expiry`, `public_key_algorithm`, `public_key_parameters`, `public_key_bits`, `public_key_category`, `public_key_weak`, `signature_algorithm`, `signature_category`, `signature_weak`, `sha256_fingerprint`, `sha256_hex`, `spki_sha256_hex`, `ski`, `aki`, `basic_constraints_valid`, `is_ca`, `path_len_constraint`, `key_usage`, `ext_key_usage`, `ca_issuers_urls`, `ocsp_urls`, `crl_distribution_points`, `is_self_signed`, and optional `pem`.

Nodes in `reconstructed_paths[].certificates` extend `CertRecord` with `in_presented_chain`, `cross_signed_group`, `is_missing`, and `missing_subject`.

## `domobs pqc --json` Schema

Top-level fields (`observation_type: "pqc"`):

| Field | Type | Description |
|---|---|---|
| `key_establishment` | object | `status`, `negotiated_group`, `negotiated_category`, `supported_pure_pq`, `supported_hybrid_pq`, `supported_experimental_pq`, `supported_classical`, `summary` |
| `authentication` | object | `handshake_signature_note`, `leaf_public_key`, `leaf_public_key_category`, `leaf_signature`, `leaf_signature_category`, `quantum_resistant_auth`, `summary` |
| `certificate_chain` | object | `overall_status`, `leaf`, `intermediates`, `roots`, `summary` (each role has `subject`, `algorithm`, `signature_algorithm`, `post_quantum`, `cnsa2_approved`, `source`) |
| `cnsa2` | object | `policy_source`, `policy_version`, `policy_date`, `profile_reference`, `disclaimer`, `assumptions`, `criteria` (each criterion has `id`, `name`, `requirement`, `status`, `observed`, `explanation`) |
| `findings` | array | Structured `Finding` objects |
| `limitations` | array | Deduplicated limitations from TLS, certificate, and PQC analysis |
| `errors` | array | Upstream errors from TLS or certificate observation |

## Scripting Examples (`jq`)

Check whether an endpoint supports TLS 1.3 and post-quantum key exchange:

```bash
domobs tls example.com --json | jq '{
  target: .target.address,
  negotiated_version: .negotiated.version,
  negotiated_kex: .negotiated.key_exchange,
  tls13: .capabilities.tls13_supported,
  pq_kex: .capabilities.pq_key_exchange_supported,
  hybrid_groups: .capabilities.hybrid_pq_groups
}'
```

Fail a CI step if any `high` or `critical` certificate findings exist:

```bash
domobs cert example.com --json | jq -e '
  [.findings[] | select(.severity == "high" or .severity == "critical")] | length == 0
'
```

Inspect days until leaf certificate expiry and whether the presented chain alone is trusted:

```bash
domobs cert example.com --json | jq '{
  leaf_subject: .presented_chain[0].subject,
  days_until_expiry: .presented_chain[0].days_until_expiry,
  presented_only_trusted: .trust.presented_chain_only_trusted,
  mozilla_trusted: .trust.mozilla_trusted,
  reconstructed_path_count: (.reconstructed_paths | length)
}'
```

Summarize CNSA 2.0 criteria statuses for a domain:

```bash
domobs pqc example.com --json | jq '.cnsa2.criteria[] | {id, status, observed}'
```
