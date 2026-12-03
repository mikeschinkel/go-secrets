package secrets

import (
	"encoding/json"
	"net/url"
	"strings"
)

// Presence names how a profile's source asks for a human before it releases
// or uses its secret. The package cannot verify any of them yet, so every
// source is reported unverified whatever its presence says.
type Presence string

const (
	// PresenceNone means the source releases its secret with no human step.
	PresenceNone Presence = "none"
	// PresenceConfirm means a confirm prompt per use, such as ssh-add -c.
	PresenceConfirm Presence = "confirm"
	// PresencePasswordManager means a password manager's approval per use.
	PresencePasswordManager Presence = "password-manager"
	// PresenceSKTouch means a FIDO security-key touch per use.
	PresenceSKTouch Presence = "sk-touch"
	// PresencePIVTouch means a PIV smart-card touch per use.
	PresencePIVTouch Presence = "piv-touch"
)

// Validate reports whether p is one of the defined presence mechanisms.
func (p Presence) Validate() (err error) {
	switch p {
	case PresenceNone, PresenceConfirm, PresencePasswordManager, PresenceSKTouch, PresencePIVTouch:
	default:
		err = NewErr(ErrInvalidPresence, "presence", string(p))
	}
	return err
}

// Profile says where one master credential lives and which repos it serves.
// The caller loads and stores profiles; the package only reads them.
type Profile struct {
	// Name identifies the profile in reports and errors.
	Name string `json:"name"`
	// Provider names the Minter that turns the source into credentials.
	Provider string `json:"provider"`
	// BaseURL is the provider's API base URL; empty means the minter's default.
	BaseURL string `json:"base_url,omitempty"`
	// Source names where the master lives, by URI, never by value.
	Source string `json:"source"`
	// Presence declares how the source asks for a human.
	Presence Presence `json:"presence"`
	// AllowUnverified opts in to a source whose presence cannot be verified.
	AllowUnverified bool `json:"allow_unverified"`
	// Repos lists the repo patterns this profile serves.
	Repos []string `json:"repos"`
	// Params holds provider-specific settings that the provider's minter decodes.
	Params json.RawMessage `json:"params,omitempty"`
}

// Validate checks the profile's own fields. A provider's minter checks Params
// separately through Minter.ValidateProfile.
func (p Profile) Validate() (err error) {
	var pattern string

	if p.Name == "" {
		err = NewErr(ErrInvalidProfile, "field", "name")
		goto end
	}
	if p.Provider == "" {
		err = NewErr(ErrInvalidProfile, "field", "provider")
		goto end
	}
	_, err = ParseSource(p.Source)
	if err != nil {
		goto end
	}
	err = p.Presence.Validate()
	if err != nil {
		goto end
	}
	if p.BaseURL != "" {
		_, err = normalizeBaseURL(p.BaseURL)
		if err != nil {
			goto end
		}
	}
	if len(p.Repos) == 0 {
		err = NewErr(ErrInvalidProfile, "field", "repos")
		goto end
	}
	for _, pattern = range p.Repos {
		_, err = ParseRepoPattern(pattern)
		if err != nil {
			goto end
		}
	}

end:
	if err != nil {
		err = WithErr(err, ErrProfile, "profile", p.Name)
	}
	return err
}

// normalizeBaseURL returns an absolute http or https URL with a lower-case
// scheme and host and no trailing slash, so two spellings of one API compare
// equal.
func normalizeBaseURL(raw string) (normalized string, err error) {
	var u *url.URL

	u, err = url.Parse(raw)
	if err != nil {
		err = NewErr(ErrInvalidBaseURL, "base_url", raw, err)
		goto end
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	if u.Scheme != "https" && u.Scheme != "http" {
		err = NewErr(ErrInvalidBaseURL, "base_url", raw)
		goto end
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		err = NewErr(ErrInvalidBaseURL, "base_url", raw)
		goto end
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	normalized = u.String()

end:
	return normalized, err
}
