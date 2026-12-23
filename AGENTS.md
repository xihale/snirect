# Snirect Agent & Contributor Guide

See [CODEMAP.md](CODEMAP.md) for the repository architecture index and [docs/build.md](docs/build.md) for full platform build instructions.

## Local Verification Commands

Run these commands from the repository root before opening a pull request:

```bash
make test                                              # Go unit tests (go test -v -race ./...)
make test-android                                      # Android Kotlin unit tests (cd android && ./gradlew testDebugUnitTest)
make lint                                              # golangci-lint (pins GOTOOLCHAIN=go1.26.2 to match CI)
make crossAll                                          # Cross-compile CLI binaries for 6 targets
GOOS=android GOARCH=arm64 go build ./android/bindings/... # Compile-check Android Go bindings
```

### Android Unit Tests (`make test-android`)

- Runs `./gradlew testDebugUnitTest` inside `android/` (JUnit + Robolectric tests under `android/app/src/test/kotlin/com/xihale/snirect/`).
- Requires JDK 17+ and the Android SDK (`compileSdk 36`).
- Does **not** require building `android/app/libs/core.aar` with `gomobile` first: when `core.aar` is absent, `android/app/build.gradle` adds a compile-only dependency on `:core-stub` (`android/core-stub/`), which provides the `core.Core`, `core.EngineCallbacks`, and `core.UpdateInfo` signatures and is never packaged into APKs. When `core.aar` is present (e.g. after `make core`), `:core-stub` is omitted automatically.
- Keep `android/gradle.properties` build cache (`org.gradle.caching=true`) and configuration cache (`org.gradle.configuration-cache=true`) settings intact.

## CI Workflows

- **`.github/workflows/ci.yml`** runs two jobs in parallel on `ubuntu-latest`:
  - `test-and-lint`: `golangci-lint`, `make test`, `make crossAll`, and `GOOS=android GOARCH=arm64 go build ./android/bindings/...`.
  - `android-unit-tests`: Temurin JDK 17, `gradle/actions/setup-gradle@v4` caching, Android SDK license acceptance, and `./gradlew testDebugUnitTest` in `android/`.
- **`.github/workflows/release-android.yml`** runs on `android-v*` tags and `workflow_dispatch`:
  - Runs Go unit tests (`make test`), enables `gradle/actions/setup-gradle@v4`, and runs `./gradlew testDebugUnitTest` before assembling `arm64` and `x86_64` release APKs and publishing GitHub Release artifacts.
