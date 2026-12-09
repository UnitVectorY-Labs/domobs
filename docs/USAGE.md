---
layout: default
title: Usage
nav_order: 3
permalink: /usage
---

# Usage
{: .no_toc }

## Table of Contents
{: .no_toc .text-delta }

- TOC
{:toc}

---

## Command Syntax

```text
domobs <command> [flags] <domain-or-url>
```

Flags may be placed either **before or after** the `<domain-or-url>` argument. For example, both of the following are equivalent:

```bash
domobs pqc --json example.com
domobs pqc example.com --json
```

Use `--` to stop flag parsing if needed.

## Subcommands

| Command | Description |
|---|---|
| `tls` | Probe TLS protocol versions, key exchange groups, cipher suites, and certificate algorithm summaries |
| `cert` | Inspect server-presented X.509 certificate chain, reconstruct trust paths, and evaluate certificate findings |
| `pqc` | Assess post-quantum cryptography readiness and observable NSA CNSA 2.0 technical criteria |
| `version` | Print build version, Go toolchain version, and OS/architecture |
| `help` | Show help for `domobs` or a specific subcommand (`domobs help tls`, `domobs help cert`, `domobs help pqc`) |

### Global Flags

| Flag | Description |
|---|---|
| `-h`, `--help` | Show usage help and exit with code `0` |
| `-v`, `--version` | Print version information and exit with code `0` |

## Subcommand Flags

### `domobs tls`

```text
domobs tls [flags] <domain-or-url>
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--json` | bool | `false` | Output structured JSON instead of plain text |
| `--no-color` | bool | `false` | Disable ANSI color output (also honored via `NO_COLOR`) |
| `--timeout` | duration | `10s` | Per-connection TCP dial and TLS handshake timeout (must be `> 0`) |

### `domobs cert`

```text
domobs cert [flags] <domain-or-url>
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--json` | bool | `false` | Output structured JSON instead of plain text |
| `--no-color` | bool | `false` | Disable ANSI color output (also honored via `NO_COLOR`) |
| `--timeout` | duration | `10s` | Network timeout for TLS connection, bundle downloads, and AIA fetches (must be `> 0`) |
| `--pem` | bool | `false` | Include PEM-encoded certificates in plain-text and JSON output |
| `--offline` | bool | `false` | Use cached CA bundles only; disables bundle downloads and AIA fetching |
| `--refresh-bundles` | bool | `false` | Force re-download of cached Mozilla CCADB root and intermediate bundles |
| `--cache-dir` | string | OS user cache dir | Override the directory used to store cached CA bundles |
| `--no-aia` | bool | `false` | Disable Authority Information Access (AIA) issuer certificate fetching |

### `domobs pqc`

```text
domobs pqc [flags] <domain-or-url>
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--json` | bool | `false` | Output structured JSON instead of plain text |
| `--no-color` | bool | `false` | Disable ANSI color output (also honored via `NO_COLOR`) |
| `--timeout` | duration | `10s` | Network timeout for TLS probes, bundle downloads, and AIA fetches (must be `> 0`) |
| `--offline` | bool | `false` | Use cached CA bundles only; disables bundle downloads and AIA fetching |
| `--refresh-bundles` | bool | `false` | Force re-download of cached Mozilla CCADB root and intermediate bundles |
| `--cache-dir` | string | OS user cache dir | Override the directory used to store cached CA bundles |
| `--no-aia` | bool | `false` | Disable Authority Information Access (AIA) issuer certificate fetching |

{: .note }
Passing `--offline` automatically disables AIA fetching as well as Mozilla CCADB bundle downloads, even if `--no-aia` is not explicitly set.

## Target Parsing

All observation commands accept a single `<domain-or-url>` argument parsed by `internal/target`. If no port is specified, `domobs` defaults to port **443**.

### Supported Target Formats

| Format | Example | Resolved Address | SNI Sent |
|---|---|---|---|
| Bare domain | `example.com` | `example.com:443` | `example.com` |
| Subdomain | `api.sub.example.com` | `api.sub.example.com:443` | `api.sub.example.com` |
| FQDN (trailing dot) | `example.com.` | `example.com:443` | `example.com` |
| Host and port | `example.com:8443` | `example.com:8443` | `example.com` |
| Internationalized domain (IDN) | `münchen.de` | `xn--mnchen-3ya.de:443` | `xn--mnchen-3ya.de` |
| URL (`https`, `http`, `tls`) | `https://example.com:8443/path?a=1` | `example.com:8443` | `example.com` |
| IPv4 literal | `192.0.2.1` or `192.0.2.1:8443` | `192.0.2.1:443` / `192.0.2.1:8443` | *(omitted)* |
| IPv6 literal | `2001:db8::1` or `[2001:db8::1]:8443` | `[2001:db8::1]:443` / `[2001:db8::1]:8443` | *(omitted)* |

### Parsing Rules and Validation

- **URL schemes**: Only `http`, `https`, and `tls` schemes are accepted. Even when `http://` is supplied without an explicit port, `domobs` still defaults to port `443` because all current commands are TLS observations.
- **IDN normalization**: Unicode hostnames are converted to lowercase Punycode (`ascii_host`) via IDNA lookup for DNS dialing, TLS SNI, and hostname verification, while preserving the Unicode display form in `host`.
- **IP targets**: When the target is an IPv4 or IPv6 literal, TLS Server Name Indication (SNI) is omitted per RFC 6066 (IP literals are not valid SNI hostnames).
- **Rejected inputs**: Empty targets, whitespace or control characters, URLs containing userinfo (`user:pass@host`), paths/queries/fragments without a URL scheme, IPv6 zone identifiers (`fe80::1%eth0`), invalid ports (outside `1`–`65535`), leading dots, double dots, or invalid DNS labels are rejected with exit code `2`.

## Output Formats

### Human-Readable Output (Default)

By default, `domobs` prints scannable, aligned tables with status checkmarks (`✓`, `~`, `✗`, `?`) and concise section takeaways to `stdout`. Errors and usage messages are written to `stderr`.

- **TTY-aware ANSI color**: Color output is automatically enabled when `stdout` is attached to an interactive terminal and automatically disabled when piped or redirected to a file.
- **Disabling color**: Pass `--no-color` to any observation subcommand or set the [`NO_COLOR`](https://no-color.org/) environment variable (any value, including empty) to force plain monochrome output.

Each report clearly separates:
- **Observations** (what the server negotiated or presented on the wire)
- **Reconstructions / Assessments** (derived trust paths, readiness scorecards, and CNSA 2.0 criteria)
- **Findings** (actionable security or configuration observations with severity badges, details, and remediation guidance)

### Structured JSON Output (`--json`)

Passing `--json` writes a single 2-space indented JSON document to `stdout` with HTML escaping disabled (`SetEscapeHTML(false)`). See [JSON Output](JSON.md) for full field schemas and `jq` examples.

## Exit Codes

`domobs` uses deterministic exit codes suitable for scripts and CI jobs:

| Code | Meaning | Examples |
|---|---|---|
| `0` | Success | Observation completed and report written, or `--help` / `--version` printed |
| `1` | Runtime error | TCP dial failure, DNS resolution failure, baseline TLS handshake failure, or output write error |
| `2` | Usage / input error | Missing or unknown subcommand, unknown flag, `--timeout <= 0`, missing/extra positional arguments, or invalid target syntax |

{: .important }
Exit code `0` indicates that the **observation succeeded**, not that the target passed all security or CNSA 2.0 checks. To enforce policy gates in CI, inspect the `--json` output (for example, `findings` severities or `cnsa_2_0.criteria` statuses) with `jq`.

## Examples

```bash
# Basic TLS capability probe
domobs tls example.com

# TLS probe on a custom port with a shorter timeout
domobs tls --timeout 5s mail.example.com:993

# Certificate chain inspection including PEM blocks
domobs cert --pem example.com

# Offline certificate inspection using a custom bundle cache directory
domobs cert --offline --cache-dir /var/cache/domobs example.com

# Force refresh of Mozilla CCADB root and intermediate bundles
domobs cert --refresh-bundles example.com

# Disable AIA chasing while still using cached Mozilla CCADB bundles
domobs cert --no-aia example.com

# Post-quantum and CNSA 2.0 readiness report in JSON
domobs pqc https://example.com --json
```
