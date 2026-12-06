## Why change the interface

`Minter.Mint` receives the broker's client in `MintRequest`, but `Revoke` receives none, so a minter can only revoke through `cred.Transport(nil)`, which falls back to `http.DefaultTransport`. Behind a private CA or proxy (GitHub Enterprise Server) the mint succeeds and the revoke fails. Mike chose (2026-12-03, in go-ghutil's minter planning) to change go-secrets' interface rather than work around it in the minter: go-secrets is unreleased and only the test module's fake minter implements `Minter`, so breaking it now costs nothing, and it must land before the first release that go-ghutil's GitHub App minter requires.

## Why a RevokeRequest struct (Mike's choice, 2026-12-06)

Options weighed:

- A: an extra positional `client *http.Client` parameter. Smallest change, but any later need (profile, base URL) breaks the interface again, after release.
- B: `Revoke(ctx, RevokeRequest)`. Chosen. Matches `Mint(ctx, MintRequest)`, and new fields do not break minters.
- C: broker hands an already-authorized client. Rejected: it forces revoking as the credential itself, which a provider that revokes with its master cannot use, and the broker must copy `*http.Client` fields.
- D: `Revoke(ctx, cred, RevokeArgs)`. Rejected in favour of B because the package already names by direction: `...Args` is what callers hand into the package (`BrokerArgs`, `MintArgs`, `CredentialArgs`, all by value), `...Request` is what the broker hands to plugged-in code (`MintRequest`, `GateRequest`). Revoke is broker-to-minter.

## Test design

A TLS server trusted only by its own `Client()` reproduces the private-CA failure exactly: a revoke through `cred.Transport(nil)` fails certificate verification, so a recorded revoke proves the broker's client carried it.
