Objective: the Go package an application uses to resolve and mint credentials without exposing them, built so providers beyond GitHub fit later. Endless (E-2723) is the first consumer; read E-2698's outcome and E-2721's findings in the endless project first.

Mike's framing: go-secrets provides the package an application uses to build and manage secrets; how profiles and secrets are stored is decided by each application (Endless uses go-cfgstore). So the package takes parsed profiles from its caller and does no storage of its own.

Must have:
- Source resolution by URI: ssh-agent://<fingerprint> (a signer; the key never leaves the agent), file://, env://, cmd:// (no shell), op:// (passed to `op read` unchanged); keychain:// refused as not yet supported. Resolution reports which source it used, never the value. No environment variable overrides a configured source (GH_TOKEN and GITHUB_TOKEN are never read); env:// reads only the variable it names. No plaintext fallback.
- A source may yield a signer, a private-key PEM, or a static token. A static token is of unknown scope and is treated as a full master.
- A minter interface with mint and revoke. A credential per capability (for GitHub: trigger = actions:write, watch = actions:read), each narrowed to the one repo the operation targets.
- A GitHub App minter: signs the App JWT as RS256 through ssh-agent (golang.org/x/crypto/ssh/agent, always SignatureFlagRsaSha256; non-RSA keys refused) or in-process from a PEM; finds the installation with GET repos/{owner}/{repo}/installation; exchanges for an installation token; revokes with DELETE installation/token. Static tokens pass through unminted and unrevoked, flagged.
- Revocation on every exit path the caller hands it (including signal-driven cancellation); a failed revoke is reported, never ignored.
- Presence: each profile declares its presence mechanism (none, confirm, password-manager, sk-touch, piv-touch); an unverified source is usable only with an explicit opt-in and is flagged on every use. Every source is unverified until attestation exists. The caller can inject a gate (Endless refuses to mint when an agent is the actor) without the package knowing about agents.
- Profile selection: each profile lists the repos it serves as patterns; the most specific match wins; an exact tie is refused; the package can list ties and overlaps for a caller's doctor or check command.
- Tokens never leave the process: no API returns one for printing, none goes into a child's environment, errors and logs redact Authorization. Tests may reach tokens through export_test.go only.
- cgo-free. go-doterr is a drop-in copy, never a module dependency.

Not in this package: dispatching or following workflow runs (that stays in Endless).
