// Package secrets lets a program get short-lived, narrow credentials from a
// master secret without exposing either.
//
// The caller hands a Broker its parsed profiles and the providers' minters.
// Broker.Mint selects the profile that serves a repo, runs the caller's Gate,
// resolves the profile's source (ssh-agent, file, env, cmd or op) and mints
// one Credential per Capability through the provider's Minter. A Credential is
// opaque: it is used only through Credential.Transport, which is locked to the
// provider's API host. Lease.Release revokes what was minted, even after a
// signal has cancelled the caller's context.
//
// The package stores nothing and prints nothing; what a caller should show
// comes back in a Report, whose flags the caller shows on every use.
package secrets
