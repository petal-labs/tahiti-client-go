# Security Policy

Security is a primary goal of the Tahiti Go client (`github.com/petal-labs/tahiti-client-go/client`) and its PetalFlow integration (`petalflow/`). This document explains how to report a vulnerability and summarizes the repository's security boundaries.

## Supported Versions

We provide security fixes for the latest release and the `main` branch.

| Version | Supported |
| --- | --- |
| `main` / latest `1.x` | Yes |
| Earlier snapshots | No |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the **Security** tab in `petal-labs/tahiti-client-go`.
2. Select **Report a vulnerability**.
3. Describe the affected package, reproduction steps, and security impact.

For vulnerabilities in the Tahiti control-plane service, guest helper, or sandbox isolation rather than this Go client, report them through GitHub Security Advisories in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti/security/advisories/new).

Include a minimal proof of concept if you can. Do not test against systems you do not own.

## Response Process

- **Acknowledgment:** We aim to acknowledge your report within 3 business days.
- **Triage:** We confirm the issue, assess severity, and agree on a fix timeline with you.
- **Fix and disclosure:** We develop a fix in a private branch, publish a patched release, and credit you in the advisory if you wish.

## Security Invariants

See [`docs/security.md`](docs/security.md) for the full TLS/PQC guardrail specification and the `petalflow/` cryptographic surface inventory (`petal-labs/tahiti#218`). Summary of key boundaries:

- **TLS 1.3 only with hybrid post-quantum key exchange:** `client.New` enforces TLS 1.3, rejects `MaxVersion` below TLS 1.3, and prefers hybrid `tls.X25519MLKEM768` by default (with an explicit `KeyExchangeClassical` opt-out for legacy middleboxes).
- **Explicit trust anchors and verified certificates:** `Config.TLS` and `Config.TLS.RootCAs` are required; `InsecureSkipVerify` is rejected fail-closed.
- **Isolated transport and redacted errors:** No HTTP proxies, no redirects, no compression, strictly bounded closed-schema JSON decoding, and `Error` values that never echo payloads, credentials, or raw transport errors.
- **Version fencing:** Data-plane and renewal responses negotiated below required minor versions fail closed with `KindIncompatibleVersion`.
