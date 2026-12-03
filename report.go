package secrets

import (
	"context"
	"slices"

	"github.com/mikeschinkel/go-dt"
)

// Flag marks something about a lease the caller should show on every use.
type Flag string

const (
	// FlagUnverified marks a source whose presence the package could not verify.
	FlagUnverified Flag = "unverified"
	// FlagStaticToken marks a static token passed through without minting.
	FlagStaticToken Flag = "static-token"
	// FlagFullMaster marks a credential of unknown scope.
	FlagFullMaster Flag = "full-master"
	// FlagUnminted marks credentials that were not minted.
	FlagUnminted Flag = "unminted"
	// FlagUnrevocable marks credentials Release cannot revoke.
	FlagUnrevocable Flag = "unrevocable"
)

// Report says which source a lease used and how, never the value. Callers
// show its flags on every use.
type Report struct {
	Profile      string
	Provider     string
	BaseURL      string
	Repo         string
	Capabilities []string
	SourceURI    string
	SourceKind   SourceKind
	MaterialKind MaterialKind
	Presence     Presence
	// Verified is false until presence can be attested.
	Verified bool
	// AgentSocket is the ssh-agent socket used, for an ssh-agent source.
	AgentSocket dt.Filepath
	// OpPath is the op binary used, for an op source.
	OpPath dt.Filepath
	Flags  []Flag
}

// HasFlag reports whether the report carries flag.
func (r Report) HasFlag(flag Flag) bool {
	return slices.Contains(r.Flags, flag)
}

// GateRequest describes a mint the caller's Gate may refuse. The gate runs
// before any source is touched, so a refusal never triggers a prompt.
type GateRequest struct {
	Profile      string
	Provider     string
	BaseURL      string
	Repo         string
	Capabilities []string
	SourceKind   SourceKind
	Presence     Presence
}

// Gate lets the caller refuse a mint, for instance when an agent rather than
// a person is the actor. Returning an error refuses it.
type Gate func(ctx context.Context, req GateRequest) error
