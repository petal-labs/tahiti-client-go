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

## Usage

Construct a mutual-TLS `client.Client` with an explicit CA root pool and workload certificate, acquire a sandbox with an idempotency key, execute under the lease, and release on exit:

```go
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/petal-labs/tahiti-client-go/client"
)

func main() {
	ctx := context.Background()

	rootPEM, err := os.ReadFile("/path/to/tahiti-ca.pem")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		log.Fatal("invalid CA bundle")
	}
	identity, err := tls.LoadX509KeyPair("/path/to/client.crt", "/path/to/client.key")
	if err != nil {
		log.Fatal(err)
	}

	c, err := client.New(client.Config{
		BaseURL: "https://tahiti.example.internal:8443",
		TLS: &tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{identity},
		},
		Timeout: time.Minute,
	})
	if err != nil {
		log.Fatal(err)
	}

	version := client.ProtocolVersion{Major: client.ProtocolMajor, Minor: client.ProtocolMinor}
	key := "claim-demo-1"
	spec := client.SandboxSpec{
		Version:   version,
		SandboxId: "demo-1",
		Image:     "ghcr.io/petal-labs/tahiti-guest@sha256:...",
		Scopes:    []string{"process.exec"},
	}

	// Acquire the sandbox and replay with the same idempotency key until Ready.
	claim, err := c.CreateSandbox(ctx, key, spec)
	if err != nil {
		log.Fatal(err)
	}
	for claim.State == client.SandboxPending {
		time.Sleep(2 * time.Second)
		claim, err = c.CreateSandbox(ctx, key, spec)
		if err != nil {
			log.Fatal(err)
		}
	}
	defer func() { _, _ = c.ReleaseSandbox(context.Background(), key, claim.SandboxId) }()

	// Run a command under the acquired lease (v1.9 returns bounded output).
	res, err := c.Exec(ctx, claim.LeaseId, client.ExecRequest{
		Version:   version,
		SandboxId: claim.SandboxId,
		Argv:      []string{"/bin/echo", "hello from tahiti"},
		TimeoutMs: 10000,
		Scopes:    []string{"process.exec"},
	})
	if err != nil {
		log.Fatal(err)
	}
	if res != nil {
		fmt.Printf("%s", res.Stdout)
	}
}
```

For networks with legacy middleboxes that drop larger hybrid `X25519MLKEM768` `ClientHello` records, set `KeyExchange: client.KeyExchangeClassical`:

```go
c, err := client.New(client.Config{
	BaseURL:     "https://tahiti.example.internal:8443",
	TLS:         &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{identity}},
	KeyExchange: client.KeyExchangeClassical,
})
```

A complete runnable example covering directory creation, SHA-256 file writes, reads, listings, command execution, lease renewal, and cleanup lives in [`examples/basic/main.go`](examples/basic/main.go):

```sh
TAHITI_URL=https://localhost:8443 \
TAHITI_CA_CERT=/path/to/ca.pem \
TAHITI_CLIENT_CERT=/path/to/client.crt \
TAHITI_CLIENT_KEY=/path/to/client.key \
TAHITI_IMAGE=ghcr.io/petal-labs/tahiti-guest@sha256:... \
  go run ./examples/basic
```

## Verification

```sh
go vet ./...
go test -race -count=1 ./...
(cd petalflow && go vet ./... && go test -race -count=1 ./...)
```

## Contributing & Security

- See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for development setup and contribution guidelines.
- Report security vulnerabilities privately following [`SECURITY.md`](SECURITY.md).

## License

Licensed under the [MIT License](LICENSE).
