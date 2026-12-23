# AGENTS.md

Repository instructions for coding agents and contributors working in `xihale/snirect`.

For repository architecture, module index, entry points, and platform build commands, see `CODEMAP.md`.

## Local CI Verification Commands

Before committing or opening a pull request, run the relevant local verification checks matching `.github/workflows/ci.yml`:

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

# Verify ./ios/core has zero gVisor dependencies (required for the 24 MiB iOS memory cap)
make check-ios-deps

# Cross-compile the desktop CLI for all supported targets
make crossAll

# Compile-check Android mobile bindings
GOOS=android GOARCH=arm64 go build ./android/bindings/...
```

For iOS-focused changes, also run the targeted race tests from `.github/workflows/release-ios.yml`:

```bash
go test -race ./internal/update ./internal/cert ./internal/proxy ./ios/core
make check-ios-deps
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

## Key Invariants

- **Zero-gVisor in `./ios/core`**: `gvisor.dev/gvisor` is declared in `go.mod` for Android TUN bindings (`./android/bindings`), but must never be transitively imported by `./ios/core` due to the iOS Network Extension memory cap (`ios/core/engine.go`). Always run `make check-ios-deps` when modifying shared packages under `internal/` or `ios/core/`.
