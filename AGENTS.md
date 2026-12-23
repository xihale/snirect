# AGENTS.md

Repository instructions for coding agents working in `xihale/snirect`.

For repository architecture, module index, and entry points, see `CODEMAP.md`.

## Local CI Verification Commands

Before committing or opening a pull request, run the relevant local verification checks matching `.github/workflows/ci.yml`:

```bash
# Run all Go unit tests with the race detector
make test

# Run golangci-lint
make lint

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

## Key Invariants

- **Zero-gVisor in `./ios/core`**: `gvisor.dev/gvisor` is declared in `go.mod` for Android TUN bindings (`./android/bindings`), but must never be transitively imported by `./ios/core` due to the iOS Network Extension memory cap (`ios/core/engine.go`). Always run `make check-ios-deps` when modifying shared packages under `internal/` or `ios/core/`.
