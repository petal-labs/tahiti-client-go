# Agent rules

These rules apply to every coding agent working in this repository.
`CLAUDE.md` carries the same rules for Claude Code.

## GitHub workflow

1. **Create a feature branch before starting work.** Branch from an up-to-date
   `main` before changing any file. Never commit to `main` directly.
   - Issue work: `feature/issue-<number>-<short-slug>`
   - Fixes: `fix/<short-slug>`
   - Documentation: `docs/<short-slug>`
2. **Commit only after all tests pass.** Run the checks listed in `README.md`
   that cover the change: `gofmt -l .`, `go vet ./...`, and
   `go test -race -count=1 ./...` in both the root module and `petalflow/`.
   Fix failures before committing. Use semantic commit messages, such as
   `feat(client): ...` or `docs(client): ...`, and never commit secrets.
3. **Open a non-draft pull request after committing.** Push the branch and
   create the PR against `main` with `gh pr create`, without `--draft`. Include
   `Closes #<issue>` when the work completes an issue. Then wait for CI and
   report the results.

## GitHub access and the sandbox

`gh` and `git push` need network access and the user's stored GitHub
credentials. A sandboxed shell often blocks both, so a sandboxed command can
fail even though access is available. Typical errors are connection, DNS,
TLS, or keyring errors, or `gh auth status` saying you are not logged in.

- Never report that GitHub access is unavailable based only on a command run
  inside the sandbox.
- When `gh` or a git network command fails inside the sandbox, rerun it
  outside the sandbox. In Codex, request escalated permissions for that
  command.
- To check access, run `gh auth status` outside the sandbox. Report missing
  access only if that check also fails, and include its exact output.
- Keep using the sandbox for everything else. Run outside it only the GitHub
  commands that need network access or credentials.
