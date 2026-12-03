# Why this shape (decided with Mike on 2026-12-02)

- **Repo patterns (Q1 B):** each part a literal or a literal prefix ending in `*`. Full globs would make ranking surprising and overlap detection inexact; three fixed forms could not serve name families such as `go-*`. With prefixes, two patterns tie only when identical, so `CheckProfiles` is exact.
- **One presence prompt per command (Q2 C):** `Mint` takes every capability the operation needs and the minter signs one JWT for all of them, then discards it. One JWT per mint would cost a touch per credential; a JWT cached on the broker would keep a key able to mint anything the App can, for up to nine minutes.
- **Caller-defined capabilities (Q3 B):** the caller is the trusted program that holds the bounded operations (E-2698), so new operations (for example, creating a release) need no package release. Every token is still narrowed to one repo.
- **`cmd://` arguments (Q4 D):** `+` separates arguments and each is percent-decoded, so hand-written profiles stay short; a URI cannot contain spaces. The README states that a literal `+` is `%2B`, because standard form encoding reads `+` as a space.
- **The GitHub minter lives in go-ghutil (Q5 B1):** go-ghutil imports go-secrets and implements `Minter`, as a `database/sql` driver imports `database/sql/driver`. go-secrets stays provider-neutral and never pulls in go-github. Mike counts the two-repo release as a use case for Gomion. The earlier constraints that go-ghutil never mints and never imports go-secrets were written by another planning session, not decided by Mike, and are replaced (note on E-2732).
- **Prior art (Q6 B):** google/go-github is the base for E-2734's calls; bradleyfalzon/ghinstallation (Apache 2.0) may be read for edge cases but none of its code is copied, so go-ghutil stays MIT. Learning a design does not carry the license; copying code would.

## Decided without asking (listed to Mike, not objected to)

- A credential is used only through `Transport`, locked to its provider's API host. No method returns a token. Tests observe tokens at a fake server, so the brief's `export_test.go` route is not needed, and an in-package test file would break ED-1650.
- `SSH_AUTH_SOCK` only locates the agent; the fingerprint pins the key, so a different agent cannot substitute a key it does not hold.
- A `cmd://` program must be an absolute path, so a changed PATH cannot swap in another program. `op` may come from PATH, but the report names the binary used, and an agent able to run a fake `op` could already run `op read` itself.
- PEM versus token is decided by content, so a profile does not have to declare it.
- No automatic token refresh: re-signing mid-command would raise an unexpected presence prompt. A credential reports its expiry and refuses after it; the caller mints again.
- `Release` uses `context.WithoutCancel` so signal-driven cancellation still revokes. Tokens left behind by SIGKILL expire within an hour; nothing in-process can prevent that.
- Profiles are JSON-tagged structs, since Endless stores them with go-cfgstore.

## Prior-art findings for E-2734

Recorded in E-2734's analysis. Two findings shaped this package: GitHub widens an installation token to every repository and every App permission when the request's filters are empty, without an error, so the broker refuses an empty repo or a capability with no permissions before any minter runs; and GitHub's stateless installation tokens have no fixed length, so `Credential` assumes no token format.
