# Tahiti Go Client

Official versioned Go protocol client (`github.com/petal-labs/tahiti-client-go/client`)
and PetalFlow integration (`petalflow/`) for the [Tahiti](https://github.com/petal-labs/tahiti)
agent sandbox.

## Provenance

Extracted from `petal-labs/tahiti` (synced to protocol `v1.9.0`, including bounded `execSandbox` output).
The `petalflow/` submodule lives here while `tahiti-client-go` is private so public
`petal-labs/petalflow` CI does not depend on a private module; it can be moved into
`petal-labs/petalflow` once `tahiti-client-go` is made public.

## TLS 1.3 and Post-Quantum Cryptography

Built on **Go 1.27.1**, `client.New` enforces ADR-038 transport invariants fail-closed:

- **Explicit trust anchors required:** `Config.TLS` and `Config.TLS.RootCAs` must be non-nil (`KindInvalidRequest` otherwise); callers can no longer silently fall back to ambient OS trust roots. *(Compatibility note: update any caller that previously passed `&tls.Config{}` without `RootCAs` to supply an explicit `x509.CertPool`.)*
- **TLS 1.3 only & verified certificates:** `InsecureSkipVerify: true` and `MaxVersion < tls.VersionTLS13` are rejected with `KindInvalidRequest`; `MinVersion` is raised to `tls.VersionTLS13` and ALPN is fixed to `http/1.1`.
- **Hybrid `X25519MLKEM768` by default:** `Config.KeyExchange` defaults to `KeyExchangeHybrid`, preferring `tls.X25519MLKEM768` with automatic fallback to classical curves against older servers. Classical-only `CurvePreferences` are rejected unless the caller opts out explicitly.
- **Middlebox opt-out:** Callers behind legacy middleboxes that drop larger hybrid `ClientHello` records may set `Config.KeyExchange = client.KeyExchangeClassical` (mirroring `tahiti-client-rust`'s `KeyExchangePolicy::Classical`).
- **ADR-038 connection-per-call note:** `client.New` sets `DisableKeepAlives: true` (one full TLS 1.3 + mTLS handshake per call). Monitor handshake latency and TCP initial-window pressure as hybrid `X25519MLKEM768` (~1.2 KiB each way) and future ML-DSA certificate chains (~10–15+ KiB) are deployed.

See [`docs/security.md`](docs/security.md) for the full `client` guardrail specification and the `petalflow/` TLS and cryptographic surface inventory (`petal-labs/tahiti#218`).

## Usage & Verification

```sh
go vet ./...
go test -race -count=1 ./...
(cd petalflow && go vet ./... && go test -race -count=1 ./...)
```
