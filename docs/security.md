# Security and Cryptographic Posture

This document describes the TLS 1.3 and post-quantum cryptography (PQC) guardrails enforced by `tahiti-client-go` and inventories the cryptographic surfaces in the `petalflow/` submodule (referenced from `petal-labs/tahiti#218`).

## Go Client (`client`) TLS 1.3 & PQC Guardrails

Built on **Go 1.27.1**, `client.New` enforces ADR-038 transport invariants fail-closed before any network I/O occurs:

- **Explicit trust anchors (`RootCAs` required):** `Config.TLS == nil` and `Config.TLS.RootCAs == nil` are rejected with `KindInvalidRequest`. The client never silently falls back to the ambient OS root store.
- **No certificate verification bypass:** `Config.TLS.InsecureSkipVerify == true` is rejected with `KindInvalidRequest`.
- **TLS 1.3 only:** `Config.TLS.MaxVersion != 0 && Config.TLS.MaxVersion < tls.VersionTLS13` (and `MinVersion > tls.VersionTLS13`) are rejected with `KindInvalidRequest`. `MinVersion` is raised to `tls.VersionTLS13` and ALPN is fixed to `http/1.1`.
- **Hybrid `X25519MLKEM768` by default:** When `Config.KeyExchange` is empty or `KeyExchangeHybrid`:
  - Empty `CurvePreferences` is populated with `[]tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}`, ensuring hybrid post-quantum key exchange is offered first regardless of ambient `GODEBUG` settings while falling back cleanly to classical curves against older servers.
  - Caller-supplied `CurvePreferences` that omit `tls.X25519MLKEM768` are rejected with `KindInvalidRequest` so callers cannot accidentally disable hybrid key exchange.
- **Explicit classical opt-out (`KeyExchangeClassical`):** Callers operating behind legacy middleboxes that drop larger hybrid `ClientHello` records may set `Config.KeyExchange = client.KeyExchangeClassical` (mirroring `tahiti-client-rust`'s `KeyExchangePolicy::Classical` and `petal-labs/tahiti#214`). Under `KeyExchangeClassical`, empty `CurvePreferences` defaults to classical groups (`X25519`, `P-256`, `P-384`), and contradictory post-quantum `CurvePreferences` are rejected fail-closed.
- **TLS 1.3 cipher suites:** Go's `crypto/tls` does not expose `CipherSuites` filtering for TLS 1.3; Tahiti servers enforce 256-bit suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`) on the server side.
- **Isolated transport:** No HTTP proxies (`Proxy: nil`), no automatic redirects, no HTTP compression, and redacted `Error` values that never echo request/response payloads or underlying transport error text.

### ADR-038 Connection-Per-Call (`DisableKeepAlives: true`) & ML-DSA Readiness Note

Per ADR-038, `client.New` sets `DisableKeepAlives: true`, performing a full TLS 1.3 + mutual-TLS handshake on every call. With hybrid `X25519MLKEM768` (~1.2 KiB each way), handshake overhead remains small, but ahead of future ML-DSA-65/87 mutual certificate chains (~10–15+ KiB per handshake across client and server chains), operators and maintainers should benchmark per-call handshake latency and TCP initial-window (CWND) impact and evaluate bounded, lease-scoped connection reuse before enabling ML-DSA mTLS certificates in production.

## `petalflow/` Submodule Cryptographic Inventory (`petal-labs/tahiti#218`)

| Component | Algorithm & Library | Configuration & Bounds | Quantum Status | Notes / Migration Trigger |
| --- | --- | --- | --- | --- |
| **Azure Blob & Entra ID HTTP client** (`petalflow/blobbindings.go`: `tls13Client`) | TLS 1.3 only (`MinVersion: tls.VersionTLS13`); Go 1.27 default `CurvePreferences` (`X25519MLKEM768` preferred); redirects disabled (`http.ErrUseLastResponse`) | Constructs `&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}` internally (callers cannot set `InsecureSkipVerify`). Clones `http.DefaultTransport` so ambient proxies and OS roots apply when `RootCAs == nil`. | **Mitigated (HNDL)** for KX against PQ-capable Azure/Entra endpoints | Retaining optional `RootCAs` (OS roots fallback) is intentional for public Microsoft cloud endpoints whose CA chains rotate on Microsoft's schedule; private/sovereign deployments should supply explicit `BlobBindingsConfig.RootCAs` / `WorkloadIdentityConfig.RootCAs`. |
| **AKS OIDC federated workload identity** (`petalflow/blobbindings.go`: `WorkloadIdentity.refresh`) | OAuth2 `jwt-bearer` client assertion exchange over HTTPS (`httpsOrigin`) | Bounded reads: `maxTokenBytes = 16 KiB`, `maxTokenResponseBytes = 64 KiB`, `minTokenLifetime = 1m`, `maxTokenLifetime = 24h`, no redirects, opaque errors (`ErrBindingStoreUnavailable` / generic token error). | **Vulnerable (Shor)** for upstream OIDC/Entra JWT signatures; **Ready** for larger PQ token sizes | `16 KiB` / `64 KiB` ceilings already accommodate larger future ML-DSA JWT assertions without protocol changes; follow Microsoft Entra ID / AKS OIDC PQ roadmap. |
| **Telemetry pseudonymizer** (`petalflow/telemetry/references.go`: `References`) | `HMAC-SHA256` (`crypto/hmac`, `crypto/sha256`), length-prefixed domain separation (`tahiti.telemetry.v1`), 128-bit (16-byte) truncated hex tag | `MinReferenceKeyBytes = 32` (256-bit minimum key); `String()` redacted. Matches Rust `tahiti-telemetry` byte-for-byte. | **Resistant** (symmetric 256-bit MAC) | Rotate deployment key per operational policy; no PQ algorithm migration required. |
| **Deterministic identifiers & argument digests** (`petalflow/lifecycle.go`: `ClaimKey`, `petalflow/blobbindings.go`: `objectPath`, `petalflow/computer/computer.go`: `ArgumentsDigest`) | `SHA-256` (`crypto/sha256` and PetalFlow `tool.ArgumentsDigest`) | Fixed-length hex digests for idempotency keys, run-binding blob object paths, and approval/audit argument binding (never secrets). | **Resistant** (NIST Category 1; non-secret deterministic identifiers) | No immediate PQ trigger; update only if upstream PetalFlow or Tahiti protocol changes digest format. |
