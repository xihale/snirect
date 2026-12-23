# AGENTS.md

This repository is the Snirect monorepo (Desktop Go CLI, Android VPN, and iOS VPN). See `CODEMAP.md` for architecture navigation and `docs/build.md` for full build and release instructions.

## Local CI Verification

Before opening or updating a pull request, run the same checks executed in `.github/workflows/ci.yml` (`lint`, `test`, and `build` jobs):

1. **Lint** (`lint` job):
   ```bash
   make lint
   ```
   - Runs `GOTOOLCHAIN=go1.26.2 golangci-lint run --timeout=5m` using `.golangci.yml` (v2 config, matching CI's `golangci-lint` `v2.12.2`).
   - **Go toolchain pin note (`Makefile:L122-L128`)**: `make lint` explicitly pins `GOTOOLCHAIN=go1.26.2` because `golangci-lint` 2.12's `staticcheck` (v0.7.0) only supports Go IR up to Go 1.26. On hosts with a newer Go version installed (such as Go 1.27), omitting this pin causes `go/types` or `buildir` failures when loading stdlib. CI uses `actions/setup-go` with `go-version-file: 'go.mod'`, so pinning `GOTOOLCHAIN=go1.26.2` locally keeps local lint results consistent with CI.

2. **Unit Tests** (`test` job):
   ```bash
   make test
   ```
   - Runs `go test -v -race ./...`.

3. **Cross-Platform CLI Build** (`build` job):
   ```bash
   make crossAll
   ```
   - Cross-compiles all 6 desktop CLI targets (`linux`/`darwin`/`windows` × `amd64`/`arm64`) into `dist/`. Run `make clean-dist` afterwards if you do not want to leave build artifacts in `dist/`.

4. **Android Bindings Compile Check** (`build` job):
   ```bash
   GOOS=android GOARCH=arm64 go build ./android/bindings/...
   ```
   - Verifies that the Go mobile bindings package compiles cleanly for `android/arm64`.

## Guardrails

- Do not weaken linter rules in `.golangci.yml` or remove `-race` from `make test` in `Makefile`.
- Keep `.github/workflows/ci.yml` free of `paths-ignore` so required branch-protection checks (`Lint`, `Test`, `Build`) always report on pull requests.
- Keep `AGENTS.md`, `docs/build.md`, and `.github/workflows/ci.yml` aligned whenever CI triggers or checks change.
