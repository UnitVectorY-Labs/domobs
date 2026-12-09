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

All reports share a streamlined top-level envelope (`type`, `observed_at`, compact `target`, `findings`, and optional `errors`):

```json
{
  "type": "tls | cert | pqc",
  "observed_at": "2026-12-09T12:00:00Z",
  "target": {
    "host": "example.com",
    "port": 443,
    "address": "example.com:443",
    "peer_ip": "93.184.216.34",
    "alpn": "h2"
  },
  "findings": [
    {
      "id": "TLS_PQ_KEX_SUPPORTED",
      "severity": "info",
      "scope": "tls",
      "title": "Post-quantum or hybrid post-quantum key exchange supported",
      "detail": "...",
      "remediation": "..."
    }
  ]
}
```

- `target.peer_ip` and `target.alpn` are included when observed (for example, on `tls` scans).
- `errors` is omitted unless non-fatal errors occurred during the observation.

### Shared Enum Values

- **`severity`**: `"info"`, `"low"`, `"medium"`, `"high"`, `"critical"`
- **`status`** (`protocols`, `key_exchange`, `cipher_suites`): `"supported"`, `"unsupported"`, `"inconclusive"`
- **`cnsa_2_0.criteria[].status`**: `"meets"`, `"partially_meets"`, `"does_not_meet"`, `"not_applicable"`, `"unable_to_determine"`

### Observations vs. Reconstructions vs. Findings

The JSON schema intentionally separates raw evidence from derived conclusions:

- **Direct observations**: `negotiated`, `protocols`, `key_exchange`, `cipher_suites`, `presented_chain`
- **Reconstructions & assessments**: `trust`, `reconstructed_paths`, `key_establishment`, `authentication`, `certificate_chain`, `cnsa_2_0`
- **Actionable findings**: `findings` (with stable `id`, `severity`, optional `scope`, `title`, `detail`, and optional `remediation`)

## `domobs tls --json` Schema

Top-level fields (`type: "tls"`):

| Field | Type | Description |
|---|---|---|
| `type` | string | Always `"tls"` |
| `observed_at` | string (RFC 3339) | UTC timestamp of the observation |
| `target` | object | Target endpoint (`host`, `port`, `address`, optional `peer_ip`, optional `alpn`) |
| `negotiated` | object | Default baseline handshake (`protocol`, `cipher_suite`, `key_exchange`, `key_exchange_class`, optional `hello_retry_request`) |
| `protocols` | array | Per-version probe results (`version`, `status`, optional `default`, `deprecated`, `insecure`) |
| `key_exchange` | array | Per-group probe results (`group`, `class`, `status`, optional `post_quantum`, `cnsa2_approved`, `default`, `hello_retry_request`) |
| `cipher_suites` | array | Supported or inconclusive cipher suites (`protocol`, `name`, `status`, optional `default`, `aead`, `forward_secrecy`, `cnsa2_approved`, `weak`, `insecure`). Unsupported suites are omitted to keep output concise. |
| `findings` | array | Structured finding objects (`id`, `severity`, `scope`, `title`, `detail`, `remediation`) |
| `errors` | array | Optional non-fatal errors collected during probing |

## `domobs cert --json` Schema

Top-level fields (`type: "cert"`):

| Field | Type | Description |
|---|---|---|
| `type` | string | Always `"cert"` |
| `observed_at` | string (RFC 3339) | UTC timestamp of the observation |
| `target` | object | Target endpoint (`host`, `port`, `address`) |
| `trust` | object | Trust and hostname validation summary (`valid`, `hostname_valid`, optional `hostname_error`, `mozilla_trusted`, optional `mozilla_error`, `system_trusted`, optional `system_error`, `presented_chain_trusted`) |
| `presented_chain` | array | Exact server-presented certificates (includes `pem` when `--pem` is passed) |
| `reconstructed_paths` | array | Candidate validation paths (`index`, `complete`, `mozilla_trusted`, `system_trusted`, optional `uses_external_certs`, `has_cross_signed`, `missing_issuer`, and `chain`) |
| `findings` | array | Structured finding objects with `scope` (`presented_chain`, `reconstructed_chain`, or `both`) |
| `errors` | array | Optional errors such as an empty presented chain |

Each certificate in `presented_chain` includes `position`, `role`, `subject`, `issuer`, optional `serial_number`, optional `sans`, `not_before`, `not_after`, `validity`, `days_until_expiry`, `public_key`, `public_key_class`, `signature_algorithm`, `signature_class`, `sha256`, optional `is_ca`, optional `trusted_anchor`, and optional `pem`.

Each node in `reconstructed_paths[].chain` includes `role`, `subject`, `issuer`, `sha256`, `source`, and optional boolean/group flags (`presented`, `trusted_anchor`, `cross_signed_group`, `missing`).

## `domobs pqc --json` Schema

Top-level fields (`type: "pqc"`):

| Field | Type | Description |
|---|---|---|
| `type` | string | Always `"pqc"` |
| `observed_at` | string (RFC 3339) | UTC timestamp of the observation |
| `target` | object | Target endpoint (`host`, `port`, `address`) |
| `key_establishment` | object | `status`, `negotiated_group`, `negotiated_class`, optional `supported_pure_pq`, `supported_hybrid_pq`, `supported_experimental_pq`, `supported_classical`, and `summary` |
| `authentication` | object | `quantum_resistant`, `leaf_public_key`, `leaf_signature`, and `summary` |
| `certificate_chain` | object | `status`, `leaf`, optional `intermediates`, optional `roots`, and `summary` (each role has `subject`, `algorithm`, `signature_algorithm`, `post_quantum`, `cnsa2_approved`, optional `source`) |
| `cnsa_2_0` | object | `policy`, `profile_reference`, and `criteria` (each criterion has `id`, `name`, `requirement`, `observed`, `status`, `explanation`) |
| `findings` | array | Structured finding objects |
| `errors` | array | Optional upstream errors from TLS or certificate observation |

## Scripting Examples (`jq`)

Check whether an endpoint supports TLS 1.3 and post-quantum key exchange:

```bash
domobs tls example.com --json | jq '{
  target: .target.address,
  peer_ip: .target.peer_ip,
  negotiated_protocol: .negotiated.protocol,
  negotiated_kex: .negotiated.key_exchange,
  tls13_supported: any(.protocols[]; .version == "TLS 1.3" and .status == "supported"),
  pq_groups: [.key_exchange[] | select(.post_quantum and .status == "supported") | .group]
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
  presented_chain_trusted: .trust.presented_chain_trusted,
  mozilla_trusted: .trust.mozilla_trusted,
  reconstructed_path_count: (.reconstructed_paths | length)
}'
```

Summarize CNSA 2.0 criteria statuses for a domain:

```bash
domobs pqc example.com --json | jq '.cnsa_2_0.criteria[] | {id, name, status, observed}'
```
