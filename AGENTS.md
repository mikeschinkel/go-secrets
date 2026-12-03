# Agent Rules for go-secrets

Run `endless guide` first. Tasks for this repo live in Endless, not in
PLAN.md or TODO.md.

## Building and testing

- Build, test and lint with `just` (`just --list`). The module requires Go
  1.27 and must build with `CGO_ENABLED=0`.
- Tests live in the `test/` module (its own `go.mod`, with a `replace` of
  `../`), never in `*_test.go` files beside the code, and never in an
  `export_test.go`. They never touch the network: providers are faked with
  `httptest`, and ssh-agent with an in-memory keyring on a Unix socket.
- CI runs with `GOWORK=off`. Use an uncommitted `go.work` for local work
  against sibling checkouts.

## doterr.go

`doterr.go` is a drop-in copy of go-doterr's `doterr.go`, with its package
line set to `secrets`. Never edit it here: change go-doterr (only with the
owner's approval) and copy it again. No `go.mod` may require or replace
go-doterr.

## The package's own rules

These are what the package promises its callers; keep every change inside
them.

- **No token leaves the package.** No exported function, method or formatter
  returns or renders a token. A credential is used only through
  `Credential.Transport`, which is locked to its API host. Errors never carry
  a token, an `Authorization` value or a helper's stdout.
- **No storage and no output.** Callers hand in parsed profiles; the package
  stores nothing, prints nothing and logs nothing. What callers should show
  comes back in a `Report`.
- **No silent fallback.** A source that fails is an error. No environment
  variable overrides a configured source: apart from the variable an `env://`
  source names, only `SSH_AUTH_SOCK` (to find the agent) and `PATH` (to find
  `op`) are read, and `GH_TOKEN` and `GITHUB_TOKEN` never are.
- **Provider-neutral.** No provider code lives here. A provider implements
  `Minter` in its own module (the GitHub App minter is in go-ghutil).
- **Paths are go-dt types.** File, socket and program paths are `dt.Filepath`.

## Modules and versions

The root module is tagged `vX.Y.Z` by the Release workflow, not by hand. The
`test/` module is not versioned.
