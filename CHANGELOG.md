# Changelog

All notable changes to `tahiti-client-go` are documented in this file.

## [Unreleased]

### Added
- Fail-closed `client.New` TLS 1.3 guardrails rejecting `RootCAs == nil`, `InsecureSkipVerify == true`, `MaxVersion < tls.VersionTLS13`, `MinVersion > tls.VersionTLS13`, unknown `KeyExchangePolicy` values, classical-only `CurvePreferences` without opt-out, and contradictory post-quantum curves under `KeyExchangeClassical`.
- `KeyExchangePolicy` (`KeyExchangeHybrid` default, `KeyExchangeClassical` explicit middlebox opt-out) on `client.Config.KeyExchange`.
- TLS 1.3 and hybrid `X25519MLKEM768` handshake conformance tests in `client/conformance_test.go`.
- Runnable end-to-end client example in `examples/basic/main.go` and `Usage` documentation in `README.md`.
- Security posture and `petalflow/` cryptographic surface inventory in `docs/security.md` (`petal-labs/tahiti#218`), GitHub Actions CI (`.github/workflows/ci.yml`), and repository governance files (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`).

### Compatibility Notes
- **Breaking behavior change (fail-closed hardening):** `client.New` now requires an explicit `Config.TLS.RootCAs` (`*x509.CertPool`) and rejects `RootCAs == nil` with `KindInvalidRequest`, aligned with ADR-038 and `tahiti-client-rust`. Callers that previously relied on silent OS root-store fallback must supply explicit CA roots.
