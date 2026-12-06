# go-secrets

A Go package that lets a program get short-lived, narrow credentials from a
master secret without ever exposing either of them.

The program hands go-secrets the profiles it has loaded. go-secrets picks the
profile that serves a repo, resolves where its master lives, and has the
provider's minter turn it into one credential per capability, each narrowed to
that one repo. The program then uses each credential only through an
`http.RoundTripper` locked to the provider's API host, and releases the lease
when it is done, which revokes what was minted.

go-secrets stores nothing, prints nothing and holds no provider code.
Providers implement `Minter` in their own modules. The GitHub App minter
lives in [go-ghutil](https://github.com/mikeschinkel/go-ghutil).

```go
broker, err := secrets.NewBroker(secrets.BrokerArgs{
	Profiles: profiles,                       // parsed by the caller
	Minters:  []secrets.Minter{githubMinter}, // from a provider module
	Gate:     refuseAgents,                   // optional
})

ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
defer stop()

lease, err := broker.Mint(ctx, secrets.MintArgs{
	Provider:     "github",
	Repo:         "mikeschinkel/go-secrets",
	Capabilities: []secrets.Capability{trigger, watch},
})
if err != nil {
	return err
}
// Release revokes even after the signal has cancelled ctx.
defer func() { err = errors.Join(err, lease.Release(ctx)) }()

showFlags(lease.Report()) // show them on every use

cred, err := lease.Credential("trigger")
client := &http.Client{Transport: cred.Transport(nil)}
```

## Profiles

A profile says where one master lives and which repos it serves. The caller
loads and stores profiles however it likes; `Profile` carries JSON tags:

```json
{
  "name": "github-release",
  "provider": "github",
  "base_url": "https://api.github.com",
  "source": "ssh-agent://SHA256:3pCcjDN0cB7S0z1x4Df2/OkzqN0Q2l6T6pEo7m4wqXk",
  "presence": "piv-touch",
  "allow_unverified": true,
  "repos": ["mikeschinkel/go-*", "mikeschinkel/endless"],
  "params": { "client_id": "Iv23liExample" }
}
```

- `base_url` is the provider's API; leave it out for the minter's default.
- `params` belong to the provider's minter, which checks them.
- `NewBroker` refuses any invalid profile.

## Sources

A source names where the master lives, by URI, never by value. Resolution
reports which source it used, never the value. A source that fails is an
error: nothing falls back to another source or to plaintext.

| URI | What it does |
|-----|--------------|
| `ssh-agent://<SHA256 fingerprint>[?socket=<path>]` | Signs with the agent key that has this fingerprint. The key never leaves the agent. The socket is `socket`, else `SSH_AUTH_SOCK`. RSA keys always sign with `rsa-sha2-256`. |
| `file:///<absolute path>` | Reads the file. Refused if group or others can read it. |
| `env://<NAME>` | Reads that one variable. `GH_TOKEN` and `GITHUB_TOKEN` are refused. |
| `cmd:///<absolute program>?<arg>+<arg>` | Runs the program with no shell. Stdout is the value; stdin and stderr are the broker's, so a prompt reaches the user. |
| `op://<vault>/<item>/<field>` | Runs `op read` with the URI unchanged. `op` is `BrokerArgs.OpPath`, else found on `PATH`. |
| `keychain://…` | Refused: not yet supported. |

What a source yields is read by its content: a PEM private key becomes an
in-process signer, and anything else is a **static token**. A static token is
of unknown scope, so it is treated as a full master: it is passed through
without minting, cannot be revoked, and its lease is flagged.

No environment variable overrides a configured source. Apart from the variable
an `env://` source names, go-secrets reads only `SSH_AUTH_SOCK` (to find the
agent) and `PATH` (to find `op`).

### Writing `cmd://` arguments

Arguments follow `?`, separated by `+`. Each argument is percent-decoded, so
only four characters need encoding:

| Character | Write |
|-----------|-------|
| space | `%20` |
| `+` | `%2B` |
| `%` | `%25` |
| `#` | `%23` |

`/`, `:`, `@`, `&` and `=` may appear as they are:

```
cmd:///usr/local/bin/pass?show+github/app-key
cmd:///opt/bin/helper?--item+GitHub%20App+--field+key%2Bpem
```

Note that `+` is **not** a space here, unlike in HTML form encoding. A literal
plus (common in base64 values and in addresses like `a+b@example.com`) must be
written `%2B`.

## Presence

Each profile declares how its source asks for a human: `none`, `confirm`
(such as `ssh-add -c`), `password-manager`, `sk-touch` or `piv-touch`.

go-secrets cannot yet verify any of them, so every source is **unverified**.
A profile must set `allow_unverified` to be used at all, and every lease's
report carries the `unverified` flag. Show the report's flags on every use.

## Repo patterns

A profile's `repos` are patterns written `owner/repo`. Each part is either a
literal or a literal prefix ending in `*` (a bare `*` is the empty prefix).
Matching ignores case.

When several profiles match a repo, the most specific pattern wins. The owner
part is compared first, then the repo part; within a part, a literal beats a
longer prefix, which beats a shorter one:

```
mikeschinkel/go-secrets   beats
mikeschinkel/go-sec*      beats
mikeschinkel/go-*         beats
mikeschinkel/*            beats
mike*/*                   beats
*/*
```

Two profiles tie only when they hold the same pattern; `Mint` refuses a tied
repo with `ErrProfileTie`. `Broker.CheckProfiles` lists every tie and every
overlap, for a doctor or check command.

## Capabilities and minting

A `Capability` is a name and the provider permissions it needs, defined by
the caller:

```go
trigger := secrets.Capability{Name: "trigger", Permissions: map[string]string{"actions": "write"}}
watch := secrets.Capability{Name: "watch", Permissions: map[string]string{"actions": "read"}}
```

`Mint` takes every capability the operation needs and calls the minter once,
so one signature (and one presence prompt) serves them all. It refuses an
empty repo, no capabilities and a capability with no permissions, because a
provider may read an empty filter as "everything".

## The gate

`BrokerArgs.Gate` lets the caller refuse a mint, for instance when an agent
rather than a person is the actor. It runs before any source is touched, so a
refused mint never raises a prompt.

## Leases and revocation

`Lease.Release` revokes every minted credential and marks every credential
released. Every revoke, including the cleanup after a failed mint, goes
through `BrokerArgs.HTTPClient`, the same client the minter minted with, so a
provider behind a private CA or a proxy revokes as it mints. It runs under a context that ignores the caller's cancellation,
bounded by `BrokerArgs.RevokeTimeout`, so it still revokes after a signal. It
returns every revoke failure. Tokens are never refreshed: a credential refuses
after it expires, and the caller mints again.

## Credentials never leave the process

- No function, method or formatter returns or renders a token: `String`,
  `GoString`, `Format`, `MarshalJSON` and `LogValue` all leave it out.
- `Credential.Transport` sets `Authorization` only on a clone of a request to
  the credential's own scheme and host, so the caller's request never holds
  it, and it refuses any other host, including a redirect to one.
- Errors never carry a token, an `Authorization` value or a helper's stdout.
- `RedactHeaders` returns a copy of a header with `Authorization` and
  `Proxy-Authorization` replaced, for callers that log requests.

go-secrets is cgo-free.

## License

MIT
