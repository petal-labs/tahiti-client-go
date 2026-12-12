## Summary

<!-- Explain what changed, why it changed, and its effect on callers. -->

Closes #

## Verification

<!-- List the exact commands used to validate this change. -->

- [ ] `gofmt -l .`
- [ ] `go mod verify && go build ./... && go vet ./...`
- [ ] `go test -race -count=1 ./...`
- [ ] `(cd petalflow && go mod verify && go vet ./... && go test -race -count=1 ./...)`

## Checklist

- [ ] The change is focused and described clearly.
- [ ] New behavior and error paths are covered by tests.
- [ ] `README.md`, `docs/security.md`, and `CHANGELOG.md` are updated where needed.
- [ ] No `InsecureSkipVerify`, TLS downgrade, or ambient root fallback was introduced.
- [ ] No secrets, credentials, or sensitive data are included.
- [ ] Any breaking changes or compatibility notes are documented.
