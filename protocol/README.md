# Tahiti protocol 1.9

The public schema is [`openapi.yaml`](openapi.yaml). JSON request bodies are
limited to 65,536 bytes and use closed object schemas. Tenant identity is never
part of a request model; the service derives it from authenticated transport
context.

Sandbox creation requires an `Idempotency-Key` header containing 1–128 ASCII
letters, digits, dots, underscores, or hyphens. The manager scopes the key with
authenticated tenant and workspace identity rather than request data.

Version 1.2 adds an optional, workspace-relative `cwd` to `ExecRequest`. It
contains only normal path components; absolute paths, `.`, `..`, and empty
components are rejected (ADR-013).

Version 1.3 adds bounded workspace file reads and listings (`FileReadRequest`,
`FileListRequest`, `FileReadResult`, `FileListing`), gated by the `fs.read`
scope. Reads return at most 32,768 bytes per call and page with `offset`;
listings return at most 1,000 entries sorted by name (ADR-015).

Version 1.4 adds atomic workspace file writes and directory creation
(`FileWriteRequest`, `FileWriteResult`, `DirectoryCreateRequest`,
`DirectoryCreateResult`), gated by the `fs.write` scope. A write carries at
most 16 MiB with its declared size and lowercase hex SHA-256; it replaces an
existing regular file only when `overwrite` is true. On `/v1/files/write` the
request travels as JSON in the `Tahiti-File-Write` header and the body is the
raw content (ADR-016).

Version 1.5 adds `releaseSandbox` (`POST /v1/sandboxes/{sandbox_id}/release`).
It names the claim by the `Idempotency-Key` used to acquire it, has no body,
and is idempotent: a claim that is already released, has expired, or never
existed reports `stopped`. PetalFlow's lifecycle guard relies on this to
release on every terminal path and after a crash (ADR-039).

Version 1.6 fences the data plane by lease. `createSandbox` returns a
`SandboxClaim`: the sandbox status plus its `lease_id` and expiry. A replay of
the same `Idempotency-Key` returns the same lease, even after it was released
or expired. `execSandbox`, `readFile`, `listFiles`, `writeFile`, and
`createDirectory` require a `Tahiti-Lease-Id` header naming that lease. A
lease that is released, expired, superseded, or another workload's fails with
HTTP 409 and `stale_lease`, and nothing is done. The lease is authorization
only and never reaches the guest. A 1.6 server refuses data-plane operations
negotiated below 1.6, and clients treat a data-plane answer negotiated below
1.6 as `incompatible_version`, because that server did not check the lease
(ADR-041).

Version 1.7 adds `renewLease` (`POST /v1/leases/{lease_id}/renew`). Its body
names the lease's sandbox and no duration: the server extends the lease by
its configured lease duration, measured from now, and returns the `Lease`. A
lease that is released, expired, superseded, or another workload's fails with
HTTP 409 and `stale_lease`, and nothing changes. `getLease` reports the
caller's own lease that is no longer active the same way. Clients treat a
renewal answer negotiated below 1.7 as `incompatible_version` (ADR-041).

Version 1.8 adds the error code `unconfirmed`, with HTTP 500, for
`writeFile`. It means the write failed after its new content may have become
visible, so the content is not confirmed durable. A failure before
publication keeps its own code and leaves the target unchanged. Treat an
unconfirmed write as failed but possibly visible, and converge by reading
the file or writing it again with `overwrite`. Retrying an fsync does not
prove durability. A caller negotiated below 1.8 gets `internal` instead,
because a 1.7 client treats an unknown code as a malformed response
(ADR-016).

Version 1.9 returns bounded execution results from `execSandbox` (`POST
/v1/exec`). When negotiated at 1.9 or higher, the server waits for command
completion (up to `timeout_ms`) and returns HTTP 200 with an `ExecResult`
containing `termination` (`exited`, `signaled`, `timed_out`,
`output_limit_exceeded`, or `cancelled`), `exit_code` (when `exited`),
`signal` (when `signaled`), base64-encoded `stdout` and `stderr` each capped
at 16,384 raw bytes, `stdout_truncated` / `stderr_truncated` indicators, and
`duration_ms`. The guest continues enforcing the 1 MiB combined ADR-014
output budget, and stdout/stderr are never written to audit logs or error
envelopes. Clients negotiating 1.6–1.8 continue receiving HTTP 202 with an
empty body.

Clients send `Tahiti-Protocol-Version: <major>.<minor>`. A server accepts the
current major and selects the lower supported minor. A different major fails
with HTTP 426 and an `incompatible_version` error envelope.

## Clients & Syncing Protocol Updates

Protocol clients live in dedicated per-language repositories (ADR-038):
- **Rust:** `petal-labs/tahiti-client-rust`
- **Go:** `petal-labs/tahiti-client-go` (includes the PetalFlow integration)
- **TypeScript / JavaScript:** `petal-labs/tahiti-client-ts`
- **Python:** `petal-labs/tahiti-client-python`

Every client enforces the same contract:
- HTTPS only, over TLS 1.3, with mutual TLS;
- client-side validation of every request before sending;
- strict decoding and version-negotiation checks on every response;
- stable, redacted error kinds.

`protocol/openapi.yaml` and `protocol/fixtures/` (including
`protocol/fixtures/http/`) are the single source of truth. When bumping the
protocol version (such as 1.9.0):

1. Update `protocol/openapi.yaml`, `crates/tahiti-protocol`, and the golden
   fixtures in `petal-labs/tahiti`, and verify locally:
   ```sh
   ./tests/protocol_schema_contract.sh
   cargo test -p tahiti-protocol --test protocol_contract
   cargo test -p tahiti --test guest_data_plane
   ```
2. Copy the updated `protocol/openapi.yaml` and `protocol/fixtures/` into each
   `tahiti-client-*` repository, regenerate typed models where applicable
   (e.g., `go generate ./...` in `tahiti-client-go`), update the client's
   `exec` method to decode `ExecResult` on 1.9 (while preserving 1.8
   compatibility), and run each client's golden conformance suite.
3. Tag a matching minor release (`v1.9.0`) in each client repository once its
   conformance suite passes against the new fixtures.

