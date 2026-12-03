package secrets

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// redacted replaces a secret wherever one would otherwise be rendered.
const redacted = "REDACTED"

// Credential is a short-lived, narrow credential (or a passed-through static
// token). It is opaque: a token goes in through NewCredential and nothing
// gives it back out. The only way to use one is Transport, which adds it to
// requests bound for the credential's API host.
type Credential struct {
	token      string
	scheme     string
	baseURL    *url.URL
	capability string
	repo       string
	expiresAt  time.Time
	minted     bool

	mu       sync.Mutex
	released bool
}

// CredentialArgs carries what a Minter knows about a credential it minted.
type CredentialArgs struct {
	// Token is the secret. It is never returned.
	Token string
	// Scheme is the Authorization scheme; empty means "Bearer".
	Scheme string
	// BaseURL is the API base URL; only requests to its scheme and host are
	// authorized.
	BaseURL string
	// Capability is the name of the capability this credential serves.
	Capability string
	// Repo is the one repo, owner/repo, the credential is narrowed to.
	Repo string
	// ExpiresAt is when the provider expires the token; zero means unknown.
	ExpiresAt time.Time
	// Minted is true for a credential a minter minted and must revoke.
	Minted bool
}

// NewCredential builds a credential. It assumes no token format or length,
// only that the token can travel in a header.
func NewCredential(args CredentialArgs) (c *Credential, err error) {
	var normalized string
	var u *url.URL

	if !validToken([]byte(args.Token)) || args.Token == "" {
		err = NewErr(ErrInvalidToken)
		goto end
	}
	if args.Capability == "" {
		err = NewErr(ErrInvalidCredential, "field", "capability")
		goto end
	}
	normalized, err = normalizeBaseURL(args.BaseURL)
	if err != nil {
		goto end
	}
	u, err = url.Parse(normalized)
	if err != nil {
		err = NewErr(ErrInvalidBaseURL, err)
		goto end
	}
	c = &Credential{
		token:      args.Token,
		scheme:     args.Scheme,
		baseURL:    u,
		capability: args.Capability,
		repo:       args.Repo,
		expiresAt:  args.ExpiresAt,
		minted:     args.Minted,
	}
	if c.scheme == "" {
		c.scheme = "Bearer"
	}

end:
	if err != nil {
		err = WithErr(err, ErrCredential, "capability", args.Capability)
	}
	return c, err
}

// Capability returns the name of the capability the credential serves.
func (c *Credential) Capability() string {
	return c.capability
}

// Repo returns the repo the credential is narrowed to.
func (c *Credential) Repo() string {
	return c.repo
}

// BaseURL returns the API base URL the credential is bound to.
func (c *Credential) BaseURL() string {
	return c.baseURL.String()
}

// ExpiresAt returns when the provider expires the credential; zero means
// unknown.
func (c *Credential) ExpiresAt() time.Time {
	return c.expiresAt
}

// Minted reports whether a minter minted the credential (and so revokes it).
func (c *Credential) Minted() bool {
	return c.minted
}

// Transport returns a RoundTripper that authorizes requests with the
// credential. It sets Authorization on a clone of each request whose scheme
// and host match the credential's base URL, so the caller's request never
// carries the header, and it puts the caller's request back on the response.
// It refuses any other host, an expired credential and a released one. A nil
// base means http.DefaultTransport.
func (c *Credential) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &credentialTransport{cred: c, base: base}
}

func (c *Credential) markReleased() {
	c.mu.Lock()
	c.released = true
	c.mu.Unlock()
}

func (c *Credential) isReleased() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.released
}

// String renders the credential without its token.
func (c *Credential) String() string {
	return fmt.Sprintf("secrets.Credential{capability=%s repo=%s base_url=%s minted=%t}",
		c.capability, c.repo, c.baseURL, c.minted)
}

// GoString renders the credential without its token.
func (c *Credential) GoString() string {
	return c.String()
}

// Format renders the credential without its token for every verb.
func (c *Credential) Format(f fmt.State, _ rune) {
	_, err := f.Write([]byte(c.String()))
	if err != nil {
		// fmt.State's Write records nothing a caller can act on.
		return
	}
}

// MarshalJSON renders the credential without its token.
func (c *Credential) MarshalJSON() (data []byte, err error) {
	data, err = json.Marshal(credentialJSON{
		Capability: c.capability,
		Repo:       c.repo,
		BaseURL:    c.baseURL.String(),
		ExpiresAt:  c.expiresAt,
		Minted:     c.minted,
	})
	return data, err
}

type credentialJSON struct {
	Capability string    `json:"capability"`
	Repo       string    `json:"repo"`
	BaseURL    string    `json:"base_url"`
	ExpiresAt  time.Time `json:"expires_at"`
	Minted     bool      `json:"minted"`
}

// LogValue renders the credential for slog without its token.
func (c *Credential) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("capability", c.capability),
		slog.String("repo", c.repo),
		slog.String("base_url", c.baseURL.String()),
		slog.Bool("minted", c.minted),
	)
}

// credentialTransport adds a credential to requests bound for its host.
type credentialTransport struct {
	cred *Credential
	base http.RoundTripper
}

func (t *credentialTransport) RoundTrip(req *http.Request) (resp *http.Response, err error) {
	var clone *http.Request

	err = t.check(req)
	if err != nil {
		goto end
	}
	clone = req.Clone(req.Context())
	clone.Header.Set("Authorization", t.cred.scheme+" "+t.cred.token)
	resp, err = t.base.RoundTrip(clone)
	if resp != nil {
		resp.Request = req
	}

end:
	return resp, err
}

// check refuses a released or expired credential and a request for any host
// other than the credential's.
func (t *credentialTransport) check(req *http.Request) (err error) {
	switch {
	case t.cred.isReleased():
		err = NewErr(ErrCredentialReleased)
	case !t.cred.expiresAt.IsZero() && !time.Now().Before(t.cred.expiresAt):
		err = NewErr(ErrCredentialExpired, "expired_at", t.cred.expiresAt)
	case req.URL == nil:
		err = NewErr(ErrHostNotAllowed)
	case !strings.EqualFold(req.URL.Scheme, t.cred.baseURL.Scheme) || !strings.EqualFold(req.URL.Host, t.cred.baseURL.Host):
		err = NewErr(ErrHostNotAllowed, "host", req.URL.Host, "allowed_host", t.cred.baseURL.Host)
	}
	if err != nil {
		err = WithErr(err, ErrCredential, "capability", t.cred.capability)
	}
	return err
}

// RedactHeaders returns a copy of h with Authorization and
// Proxy-Authorization replaced, for callers that log requests.
func RedactHeaders(h http.Header) (out http.Header) {
	var name string

	out = h.Clone()
	for _, name = range []string{"Authorization", "Proxy-Authorization"} {
		if out.Get(name) != "" {
			out.Set(name, redacted)
		}
	}
	return out
}
