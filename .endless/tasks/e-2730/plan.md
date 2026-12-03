# E-2730 plan: the go-secrets credential broker

## Shape

One module, `github.com/mikeschinkel/go-secrets`, with a single package `secrets` at its root. It requires only the standard library and `golang.org/x/crypto` (`ssh`, `ssh/agent`). It holds no GitHub code: the GitHub App minter is go-ghutil E-2734, which imports this package and implements `Minter`. The package stores nothing; the caller parses profiles (Endless uses go-cfgstore) and hands them in. It prints and logs nothing; everything the caller should show comes back in a `Report`.

## Files and types

- `profile.go`: `Profile` (JSON-tagged: `name`, `provider`, `base_url`, `source`, `presence`, `allow_unverified`, `repos`, `params` as `json.RawMessage` that the provider's minter decodes) and `Presence` (`none`, `confirm`, `password-manager`, `sk-touch`, `piv-touch`), with parse and validate.
- `pattern.go`: repo patterns `owner/repo`, where each part is a literal or a literal prefix ending in `*` (a bare `*` is the empty prefix). Matching ignores case. Specificity compares the owner part first, then the repo part: a literal beats a longer prefix, which beats a shorter one. `Overlaps` and `Rank` are exact because they compare prefixes.
- `select.go`: `Broker.Select(provider, repo)` keeps the profiles of that provider and API host, picks the most specific matching pattern, and refuses an exact tie with `ErrProfileTie` naming the tied profiles. `CheckProfiles([]Profile) []Finding` lists every tie (which `Select` would refuse) and every overlap (where the more specific one wins) for a caller's doctor or check command.
- `source.go`: parses a source URI and resolves it to `Material`, reporting which source it used and never the value:
  - `ssh-agent://<SHA256 fingerprint>[?socket=<path>]`: everything after `ssh-agent://` up to `?` is the fingerprint (base64 may hold `/` and `+`). It dials `socket`, or `SSH_AUTH_SOCK` when absent, lists the agent's keys, and picks the one whose `ssh.FingerprintSHA256` matches. The result is an agent-backed `Signer`; the key never leaves the agent. The connection lives until the lease is released.
  - `file:///<absolute path>`: refused when group or others can read the file (Unix).
  - `env://<NAME>`: reads only that variable. `GH_TOKEN` and `GITHUB_TOKEN` are refused.
  - `cmd:///<absolute program>?<arg>+<arg>`: the raw query is split on `+`, and each piece is percent-decoded with `url.PathUnescape` (so `%20` is a space, `%2B` a literal plus). It runs through `exec.CommandContext` with no shell. Stdout is the value; stdin and stderr are the broker's (default the process's own), so a helper's prompt reaches the user. A non-zero exit is an error that carries the exit status, never stdout.
  - `op://…`: passed unchanged to `op read`. The `op` binary is `BrokerArgs.OpPath`, else found on PATH; the report names the binary used.
  - `keychain://…`: refused with `ErrSourceNotSupported`. Any other scheme: `ErrUnknownSourceScheme`.
  - The value a source yields is sniffed: a PEM block is parsed with `ssh.ParseRawPrivateKey` into an in-process `Signer` (encrypted or unsupported keys refused); any other non-empty trimmed value is a static token. A failed source is an error; nothing falls back to another source.
- `signer.go`: `Signer` interface (`PublicKey()`, `Sign(ctx, alg, data)`) with algorithm `RS256`. The agent signer always calls `SignWithFlags(…, agent.SignatureFlagRsaSha256)`; the PEM signer uses `rsa.SignPKCS1v15` over SHA-256. Both refuse a non-RSA key for RS256.
- `minter.go`: `Minter` interface — `Provider()`, `DefaultBaseURL()`, `ValidateProfile(Profile)`, `Mint(ctx, MintRequest) ([]*Credential, error)`, `Revoke(ctx, *Credential) error`. `MintRequest` carries the profile, API base URL, repo, the capabilities, the `Signer` and the broker's `*http.Client`. `Capability` is `{Name, Permissions map[string]string}`; the caller defines them (the GitHub ones ship with E-2734).
- `credential.go`: opaque `Credential`. `NewCredential(CredentialArgs{Token, Scheme, BaseURL, Capability, Repo, ExpiresAt, Minted, Minter})` takes a token in; nothing gives one out. `Transport(base http.RoundTripper)` returns a RoundTripper that sets `Authorization` on a clone of each request whose scheme and host match the credential's base URL, refuses any other host with `ErrHostNotAllowed`, assumes no token format or length (GitHub's stateless installation tokens are not fixed-length), refuses after expiry (`ErrCredentialExpired`) or release (`ErrCredentialReleased`), and puts the caller's original request back on the response. `String`, `GoString`, `Format`, `MarshalJSON` and `LogValue` all render without the token. `RedactHeaders(http.Header)` returns a copy with `Authorization` and `Proxy-Authorization` replaced, for callers that log requests.
- `broker.go`: `NewBroker(BrokerArgs{Profiles, Minters, Gate, HTTPClient, OpPath, Stdin, Stderr, RevokeTimeout})` validates every profile (including through its minter's `ValidateProfile`). `Broker.Mint(ctx, MintArgs{Provider, Repo, Capabilities})`:
  1. refuses an empty repo, an empty capability list, a capability with no permissions, and duplicate capability names (GitHub silently widens a token when the repository or permission filter is empty, so the broker never lets one through to any minter);
  2. selects the profile;
  3. refuses a profile without `allow_unverified` (every source is unverified until attestation exists);
  4. runs the caller's `Gate(ctx, GateRequest)` before any source is touched, so a refused actor never triggers a prompt;
  5. resolves the source;
  6. for a signer, calls the minter once with every capability (one signature, one presence prompt per command); for a static token, builds one pass-through credential per capability flagged unminted, unrevocable and full master, without calling the minter;
  7. if `Mint` fails after minting some credentials, revokes those before returning the joined error.
  It returns a `Lease`.
- `lease.go`: `Lease.Credential(name)`, `Lease.Report()` and `Lease.Release(ctx)`. `Release` revokes every minted credential through its minter using `context.WithoutCancel(ctx)` bounded by `RevokeTimeout` (default 10s), so it still revokes after signal-driven cancellation; it joins and returns every revoke error, closes the agent connection, marks credentials released, and is idempotent.
- `report.go`: `Report{Profile, Provider, Repo, SourceURI, SourceKind, MaterialKind, Presence, Verified, OpPath, Flags}` with `Flags` such as `Unverified`, `StaticToken`, `FullMaster`, `Unminted`, `Unrevocable`. Every lease carries one; the package doc tells callers to show its flags on every use.
- `errors.go`: sentinel errors, used with the drop-in `doterr.go`.

## Tests

A `test/` module (its own `go.mod`, `replace ../`), per ED-1650. It uses:
- an in-memory agent (`agent.NewKeyring` served with `agent.ServeAgent` on a Unix socket in a temp dir) holding RSA and ed25519 keys, to check fingerprint selection, RS256 output verified with `rsa.VerifyPKCS1v15`, and refusal of non-RSA keys;
- a fake minter backed by an `httptest` server that issues tokens, records the `Authorization` it sees and its revoke calls. The fake server is where tests observe tokens, so no `export_test.go` accessor exists.
- table tests for pattern parsing, ranking, overlap, `Select` ties, `CheckProfiles`, every source scheme (including `cmd://` decoding and a helper program built by the test), PEM sniffing, file-permission refusal, `GH_TOKEN`/`GITHUB_TOKEN` refusal, the gate, the unverified opt-in, static-token pass-through, transport host locking and request restoration, redaction of every formatter, partial-mint cleanup, and release after context cancellation.
No test touches the network.

## Repo baseline

`go.mod` at `go 1.27.0`; `doterr.go` synced from go-doterr with its `make sync`; a `justfile` (test, lint) like go-cfgstore's; `.github/workflows/test.yml` on Go 1.27 with `GOWORK=off` and golangci-lint v2.15.0 or later; the release workflow Endless generates, whose commit-list `git log` ends with `':(exclude).endless'`; `/bin/` and Endless's per-checkout files in `.gitignore`; `AGENTS.md` with the repo's rules, imported from `CLAUDE.md` by an `@AGENTS.md` line; a README that documents profiles, every source URI (including the `cmd://` encoding rule), presence, repo patterns, the gate, and leases with a `signal.NotifyContext` example.
