# Contributing to Tahiti Go Client

Thank you for your interest in `tahiti-client-go`. This guide explains how to set up your environment, make changes, and open a pull request.

## Code of Conduct

Follow the rules in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all issues, pull requests, and discussions.

## Prerequisites

- **Go** — Use the version pinned in [`.go-version`](.go-version) (`go 1.27.1`).

## Workflow

1. Create a branch from an up-to-date `main`.
   - Issue work: `feature/issue-<number>-<short-slug>`
   - Bug fix: `fix/<short-slug>`
   - Documentation: `docs/<short-slug>`
2. Write failing tests first when fixing bugs or adding behavior, then make the smallest passing change.
3. Make small, focused commits with semantic messages, such as `feat(client): ...`, `fix(petalflow): ...`, or `docs(client): ...`.
4. Run all verification checks across both the root module and `petalflow/` before pushing.
5. Open a pull request against `main` and wait for CI checks to pass.

## Security Coding Rules

Every pull request must follow these rules:

- **Fail closed.** Reject `RootCAs == nil`, `InsecureSkipVerify == true`, invalid TLS versions, unintended classical-only `CurvePreferences`, unknown fields, invalid inputs, and malformed or oversized responses.
- **Keep TLS 1.3 everywhere.** Never downgrade `MinVersion` below `tls.VersionTLS13` or allow `InsecureSkipVerify` in production code.
- **Keep schemas closed.** Enforce strict JSON decoding with unknown-field rejection on every external protocol response and configuration object.
- **Do not log secrets or payloads.** Never expose private keys, bearer tokens, or untrusted request/response bodies in errors, logs, or telemetry.

## Checks

Run these commands from the repository root:

```sh
gofmt -l .
go mod verify
go build ./...
go vet ./...
go test -race -count=1 ./...
(cd petalflow && go mod verify && go vet ./... && go test -race -count=1 ./...)
```

## Protocol Changes

The canonical Tahiti HTTP protocol lives in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti). Do not change `protocol/openapi.yaml` or `protocol/fixtures/` independently here; update them upstream in `petal-labs/tahiti` first, sync `protocol/`, regenerate typed models with `go generate ./...`, and verify the golden conformance suite passes.

## License

By contributing to `tahiti-client-go`, you agree that your contributions are licensed under the MIT License in [`LICENSE`](LICENSE).
