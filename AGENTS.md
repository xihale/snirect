# Snirect Agent & Contributor Guide

See `CODEMAP.md` for the repository architecture, module index, and platform build commands.

## Local Verification Commands

Before committing or opening a pull request, run the same checks enforced by CI (`.github/workflows/ci.yml`):

```bash
# Check Go formatting (must produce empty output)
gofmt -l .

# Format all Go files in place
gofmt -w .

# Run static analysis
go vet ./...

# Run golangci-lint (govet, ineffassign, staticcheck, unused, misspell, and gofmt)
make lint

# Run all Go unit tests with the race detector
make test
```

### Go Toolchain Note (`make lint`)

`make lint` runs:

```bash
GOTOOLCHAIN=go1.26.2 golangci-lint run --timeout=5m
```

As documented in `Makefile`, `golangci-lint` v2.12 (`staticcheck` v0.7.0) only supports Go IR up to Go 1.26. On machines with Go 1.27+ installed locally, `go/types` may reject loading stdlib (`file requires newer Go version go1.27`) or `buildir` may panic. Pinning `GOTOOLCHAIN=go1.26.2` keeps local lint runs consistent with CI (`.github/workflows/ci.yml`, which runs `golangci-lint` `v2.12.2` against the Go version in `go.mod`).

## Pre-commit Hooks

This repository provides a lightweight `.pre-commit-config.yaml` with local system hooks (`gofmt`, `go vet`, and `golangci-lint`) that run automatically on Go file changes without network fetches on each commit.

### Prerequisites

- Go (matching `go.mod`; `GOTOOLCHAIN=go1.26.2` is cached automatically on first lint run)
- `golangci-lint` v2 (CI uses `v2.12.2`)
- `pre-commit`

### Setup & Usage

```bash
# Install the git pre-commit hook locally
pre-commit install

# Run all configured hooks manually across the repository
pre-commit run --all-files
```
