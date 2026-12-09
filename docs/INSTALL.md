---
layout: default
title: Installation
nav_order: 2
permalink: /install
---

# Installation
{: .no_toc }

## Table of Contents
{: .no_toc .text-delta }

- TOC
{:toc}

---

## Prerequisites

- **Go 1.27 or newer** (required only if installing via `go install` or building from source; `domobs` uses Go's standard library post-quantum TLS and X.509 support including `crypto/tls` ML-KEM groups and `crypto/mldsa`).
- **Network access** to target TLS endpoints. For `domobs cert` and `domobs pqc`, outbound HTTPS access is used on first run to download and cache the public Mozilla CCADB root and intermediate certificate bundles (unless `--offline` is specified).

## Installation Methods

### Download Pre-built Binary

Download pre-built binaries for Linux, macOS, and Windows from the [GitHub Releases](https://github.com/UnitVectorY-Labs/domobs/releases) page:

[![GitHub release](https://img.shields.io/github/release/UnitVectorY-Labs/domobs.svg)](https://github.com/UnitVectorY-Labs/domobs/releases/latest)

Extract the archive and place the `domobs` binary in a directory on your `PATH` (for example, `/usr/local/bin` or `~/.local/bin`).

### Install Using Go

Install the latest release directly with the Go toolchain:

```bash
go install github.com/UnitVectorY-Labs/domobs@latest
```

Ensure `$(go env GOPATH)/bin` (or `GOBIN`) is on your `PATH`.

### Build from Source

Clone the repository and build locally:

```bash
git clone https://github.com/UnitVectorY-Labs/domobs.git
cd domobs
go build -o domobs .
```

If you have [`just`](https://github.com/casey/just) installed, you can also run:

```bash
just build
```

## Verify Installation

Confirm `domobs` is installed and check its version and runtime Go version:

```bash
domobs --version
```

Example output:

```text
domobs version v0.1.0 (go1.27.0, linux/amd64)
```

You can also run `domobs version` or `domobs -v`. For a full command overview, run `domobs --help`.
