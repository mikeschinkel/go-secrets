package secrets

import (
	"context"
	"net/http"
)

// Capability names one thing an operation needs to do and the permissions
// that needs, in the provider's own terms. The caller defines its
// capabilities; the package defines none.
type Capability struct {
	// Name identifies the capability, such as "trigger" or "watch".
	Name string
	// Permissions maps a provider permission to its level, such as
	// "actions": "write". It must not be empty: a provider may read an empty
	// set as "every permission".
	Permissions map[string]string
}

// Minter turns a master into short-lived credentials narrowed to one repo,
// and revokes them. A provider package implements it.
type Minter interface {
	// Provider names the provider, matching Profile.Provider.
	Provider() string
	// DefaultBaseURL is the provider's API base URL when a profile names none.
	DefaultBaseURL() string
	// ValidateProfile checks the provider-specific parts of a profile, such
	// as Params.
	ValidateProfile(profile Profile) error
	// Mint mints one credential per requested capability, all from one use
	// of the signer where the provider allows it. If it fails, it returns any
	// credentials it did mint along with the error, so the broker revokes
	// them.
	Mint(ctx context.Context, req MintRequest) ([]*Credential, error)
	// Revoke revokes a credential this minter minted. It sends every request
	// through req.HTTPClient, the same client Mint received; to authorize as
	// the credential itself, it wraps that client's Transport with
	// req.Credential.Transport and keeps the client's other fields.
	Revoke(ctx context.Context, req RevokeRequest) error
}

// MintRequest is what the broker hands a Minter.
type MintRequest struct {
	// Profile is the profile selected for the repo.
	Profile Profile
	// BaseURL is the API base URL, normalized.
	BaseURL string
	// Repo is the one repo, owner/repo, every credential is narrowed to.
	Repo string
	// Capabilities lists every capability the operation needs.
	Capabilities []Capability
	// Signer signs with the profile's master key.
	Signer Signer
	// HTTPClient is the broker's client for the provider's API.
	HTTPClient *http.Client
}

// RevokeRequest is what the broker hands a Minter to revoke one credential.
type RevokeRequest struct {
	// Credential is the credential to revoke, one this minter minted.
	Credential *Credential
	// HTTPClient is the broker's client for the provider's API, the same one
	// MintRequest carried. It is never nil.
	HTTPClient *http.Client
}
