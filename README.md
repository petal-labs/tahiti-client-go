# Tahiti Go Client

Official versioned Go protocol client (`github.com/petal-labs/tahiti-client-go/client`)
and PetalFlow integration (`petalflow/`) for the [Tahiti](https://github.com/petal-labs/tahiti)
agent sandbox.

## Provenance

Extracted from `petal-labs/tahiti` at commit `0562492d61a921fb3810b6c784de6890c354334f` (`0562492`, protocol `v1.8.0`).
The `petalflow/` submodule lives here while `tahiti-client-go` is private so public
`petal-labs/petalflow` CI does not depend on a private module; it can be moved into
`petal-labs/petalflow` once `tahiti-client-go` is made public.

## Usage & Verification

```sh
go test -race ./...
(cd petalflow && go test -race ./...)
```
