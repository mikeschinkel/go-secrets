# Release inputs (approved by Mike, 2026-12-07)

Version: v0.1.0 (endless-go gomod next-version proposes v0.1.0, initial)

Description input for the Release workflow (no backticks, $ or double quotes: this repo's release.yml interpolates it into a double-quoted echo):

First release of go-secrets: a provider-neutral credential broker. A program hands it parsed profiles and a provider's Minter; Broker.Mint picks the profile that serves a repo, runs the caller's gate, resolves the profile's source (ssh-agent, file, env, cmd or op) and mints one short-lived credential per capability, narrowed to that repo. Credentials are opaque and used only through Credential.Transport, which is locked to the provider's API host. Lease.Release revokes them through the same HTTP client the minter minted with, even after a signal has cancelled the caller's context. File, socket and program paths are go-dt Filepath values. The package stores, prints and logs nothing, and is cgo-free. The GitHub App minter lives in go-ghutil.

P1: endless-go gomod release-check . --version v0.1.0 reported Ready at origin/main 2640d51 (E-2814 landed and pushed).
