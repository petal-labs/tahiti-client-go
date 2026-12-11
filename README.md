# Tahiti Go Client

Official versioned Go protocol client (`github.com/petal-labs/tahiti-client-go/client`)
and PetalFlow integration (`petalflow/`) for the [Tahiti](https://github.com/petal-labs/tahiti)
agent sandbox.

## Provenance

Extracted from `petal-labs/tahiti` (synced to protocol `v1.9.0`, including bounded `execSandbox` output).
The `petalflow/` submodule lives here while `tahiti-client-go` is private so public
`petal-labs/petalflow` CI does not depend on a private module; it can be moved into
`petal-labs/petalflow` once `tahiti-client-go` is made public.

## Usage & Verification

```sh
go test -race ./...
(cd petalflow && go test -race ./...)
```
