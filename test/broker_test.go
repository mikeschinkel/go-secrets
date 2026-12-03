package test

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mikeschinkel/go-dt"
	"github.com/mikeschinkel/go-secrets"
)

// callAPI sends one GET through the credential's transport to its own host.
func callAPI(t *testing.T, cred *secrets.Credential) {
	t.Helper()
	resp, err := (&http.Client{Transport: cred.Transport(nil)}).Get(cred.BaseURL() + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func releaseOK(t *testing.T, lease *secrets.Lease) {
	t.Helper()
	if err := lease.Release(context.Background()); err != nil {
		t.Errorf("Release: %v", err)
	}
}

func TestAgentSourceSignsRS256WithOneMintCall(t *testing.T) {
	rsaKey := newRSAKey(t)
	other := newRSAKey(t)
	ta := startAgent(t, other, rsaKey)
	uri := "ssh-agent://" + fingerprint(t, rsaKey) + "?socket=" + ta.socket
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", uri, "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err != nil {
		t.Fatal(err)
	}
	if f.minter.MintCalls() != 1 {
		t.Errorf("mint calls = %d, want 1 for two capabilities", f.minter.MintCalls())
	}
	req := f.minter.requests[0]
	if len(req.Capabilities) != 2 || req.Repo != "o/r" || req.BaseURL != f.api.server.URL || req.HTTPClient == nil || req.Profile.Name != "p" {
		t.Errorf("mint request = %+v", req)
	}
	sum := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, sum[:], f.minter.signatures[0]); err != nil {
		t.Errorf("agent signature does not verify as RS256: %v", err)
	}
	r := lease.Report()
	if r.MaterialKind != secrets.MaterialSigner || r.AgentSocket != dt.Filepath(ta.socket) || r.Verified || !r.HasFlag(secrets.FlagUnverified) {
		t.Errorf("report = %+v", r)
	}
	if r.HasFlag(secrets.FlagStaticToken) || r.HasFlag(secrets.FlagFullMaster) {
		t.Errorf("minted lease flagged as static: %+v", r.Flags)
	}
	for _, name := range []string{"trigger", "watch"} {
		cred, err := lease.Credential(name)
		if err != nil {
			t.Fatal(err)
		}
		if !cred.Minted() || cred.Repo() != "o/r" {
			t.Errorf("credential %s = %v", name, cred)
		}
	}
	releaseOK(t, lease)
	if got := f.api.Revoked(); len(got) != 2 {
		t.Errorf("revoked = %q, want both tokens", got)
	}
}

func TestAgentSourceUsesSSHAuthSock(t *testing.T) {
	rsaKey := newRSAKey(t)
	ta := startAgent(t, rsaKey)
	t.Setenv("SSH_AUTH_SOCK", ta.socket)
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "ssh-agent://"+fingerprint(t, rsaKey), "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	if lease.Report().AgentSocket != dt.Filepath(ta.socket) {
		t.Errorf("socket = %q", lease.Report().AgentSocket)
	}
}

func TestAgentSourceRefusals(t *testing.T) {
	edKey := newEd25519Key(t)
	rsaKey := newRSAKey(t)
	ta := startAgent(t, edKey)
	cases := map[string]struct {
		fingerprint string
		want        error
	}{
		"non-RSA key":      {fingerprint(t, edKey), secrets.ErrKeyNotRSA},
		"key not in agent": {fingerprint(t, rsaKey), secrets.ErrKeyNotFound},
	}
	for name, tc := range cases {
		uri := "ssh-agent://" + tc.fingerprint + "?socket=" + ta.socket
		f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", uri, "o/*")}})
		_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "ssh-agent://SHA256:x?socket=/tmp/e2730-no-such.sock", "o/*")}})
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if !errors.Is(err, secrets.ErrAgentUnavailable) {
		t.Errorf("missing socket: err = %v, want ErrAgentUnavailable", err)
	}
}

func TestGateRunsBeforeSourceIsTouched(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "touched")
	t.Setenv("E2730_MARKER", marker)
	script := writeScript(t, dir, "helper.sh", `touch "$E2730_MARKER"; echo tok`)
	gateErr := errors.New("an agent is the actor")
	var seen secrets.GateRequest
	f := newBroker(t, secrets.BrokerArgs{
		Gate: func(_ context.Context, req secrets.GateRequest) error {
			seen = req
			return gateErr
		},
		Profiles: []secrets.Profile{profile("p", "cmd://"+filepath.ToSlash(script), "o/*")},
	})
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if !errors.Is(err, secrets.ErrGateRefused) || !errors.Is(err, gateErr) {
		t.Fatalf("err = %v, want ErrGateRefused wrapping the gate's error", err)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("source ran although the gate refused")
	}
	if seen.Profile != "p" || seen.Repo != "o/r" || strings.Join(seen.Capabilities, ",") != "trigger,watch" || seen.SourceKind != secrets.SourceCmd || seen.Presence != secrets.PresenceConfirm {
		t.Errorf("gate saw %+v", seen)
	}
}

func TestUnverifiedSourceNeedsOptIn(t *testing.T) {
	t.Setenv("E2730_TOKEN", "tok")
	p := profile("p", "env://E2730_TOKEN", "o/*")
	p.AllowUnverified = false
	p.Presence = secrets.PresencePIVTouch
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{p}})
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if !errors.Is(err, secrets.ErrUnverifiedSource) {
		t.Errorf("err = %v, want ErrUnverifiedSource", err)
	}
}

func TestMintRefusesWideningRequests(t *testing.T) {
	t.Setenv("E2730_TOKEN", "tok")
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "env://E2730_TOKEN", "*/*")}})
	cases := map[string]struct {
		args secrets.MintArgs
		want error
	}{
		"empty repo":         {secrets.MintArgs{Provider: fakeProvider, Capabilities: []secrets.Capability{trigger}}, secrets.ErrInvalidRepo},
		"wildcard repo":      {secrets.MintArgs{Provider: fakeProvider, Repo: "o/*", Capabilities: []secrets.Capability{trigger}}, secrets.ErrInvalidRepo},
		"no capabilities":    {secrets.MintArgs{Provider: fakeProvider, Repo: "o/r"}, secrets.ErrInvalidMintRequest},
		"no permissions":     {secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{{Name: "x"}}}, secrets.ErrInvalidMintRequest},
		"empty permission":   {secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{{Name: "x", Permissions: map[string]string{"actions": ""}}}}, secrets.ErrInvalidMintRequest},
		"duplicate names":    {secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, trigger}}, secrets.ErrInvalidMintRequest},
		"unnamed capability": {secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{{Permissions: map[string]string{"a": "b"}}}}, secrets.ErrInvalidMintRequest},
	}
	for name, tc := range cases {
		_, err := f.broker.Mint(context.Background(), tc.args)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func TestPartialMintIsRevoked(t *testing.T) {
	rsaKey := newRSAKey(t)
	ta := startAgent(t, rsaKey)
	uri := "ssh-agent://" + fingerprint(t, rsaKey) + "?socket=" + ta.socket
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", uri, "o/*")}})
	f.minter.failAfter = 1
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err == nil {
		t.Fatal("want mint error")
	}
	if got := f.api.Revoked(); len(got) != 1 || !strings.HasPrefix(got[0], "tok-trigger-") {
		t.Errorf("revoked = %q, want the one minted token", got)
	}
}

// shortMinter returns fewer credentials than requested, which the broker
// must refuse and clean up.
type shortMinter struct{ *fakeMinter }

func (m shortMinter) Mint(ctx context.Context, req secrets.MintRequest) ([]*secrets.Credential, error) {
	creds, err := m.fakeMinter.Mint(ctx, req)
	if err != nil {
		return creds, err
	}
	return creds[:1], nil
}

func TestMintMismatchIsRefusedAndRevoked(t *testing.T) {
	rsaKey := newRSAKey(t)
	ta := startAgent(t, rsaKey)
	api := newFakeAPI(t)
	m := shortMinter{newFakeMinter(api)}
	b, err := secrets.NewBroker(secrets.BrokerArgs{
		Minters:  []secrets.Minter{m},
		Profiles: []secrets.Profile{profile("p", "ssh-agent://"+fingerprint(t, rsaKey)+"?socket="+ta.socket, "o/*")},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if !errors.Is(err, secrets.ErrMintMismatch) {
		t.Errorf("err = %v, want ErrMintMismatch", err)
	}
	if got := api.Revoked(); len(got) != 1 {
		t.Errorf("revoked = %q, want the returned credential revoked", got)
	}
}

func TestNewBrokerValidatesProfiles(t *testing.T) {
	api := newFakeAPI(t)
	minter := newFakeMinter(api)
	bad := func(mod func(*secrets.Profile)) secrets.Profile {
		p := profile("p", "env://E2730_TOKEN", "o/*")
		mod(&p)
		return p
	}
	cases := map[string]struct {
		profiles []secrets.Profile
		want     error
	}{
		"no name":          {[]secrets.Profile{bad(func(p *secrets.Profile) { p.Name = "" })}, secrets.ErrInvalidProfile},
		"no provider":      {[]secrets.Profile{bad(func(p *secrets.Profile) { p.Provider = "" })}, secrets.ErrInvalidProfile},
		"unknown provider": {[]secrets.Profile{bad(func(p *secrets.Profile) { p.Provider = "nobody" })}, secrets.ErrNoMinter},
		"bad presence":     {[]secrets.Profile{bad(func(p *secrets.Profile) { p.Presence = "telepathy" })}, secrets.ErrInvalidPresence},
		"no repos":         {[]secrets.Profile{bad(func(p *secrets.Profile) { p.Repos = nil })}, secrets.ErrInvalidProfile},
		"bad pattern":      {[]secrets.Profile{bad(func(p *secrets.Profile) { p.Repos = []string{"a/b/c"} })}, secrets.ErrInvalidRepoPattern},
		"bad base url":     {[]secrets.Profile{bad(func(p *secrets.Profile) { p.BaseURL = "ftp://x" })}, secrets.ErrInvalidBaseURL},
		"minter rejects":   {[]secrets.Profile{bad(func(p *secrets.Profile) { p.Params = json.RawMessage(`{"invalid":true}`) })}, secrets.ErrInvalidProfile},
		"duplicate name":   {[]secrets.Profile{profile("p", "env://A", "o/*"), profile("p", "env://B", "x/*")}, secrets.ErrDuplicateProfile},
	}
	for name, tc := range cases {
		_, err := secrets.NewBroker(secrets.BrokerArgs{Minters: []secrets.Minter{minter}, Profiles: tc.profiles})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	_, err := secrets.NewBroker(secrets.BrokerArgs{Minters: []secrets.Minter{minter, minter}})
	if !errors.Is(err, secrets.ErrDuplicateMinter) {
		t.Errorf("duplicate minter: err = %v", err)
	}
}

func TestProfileJSON(t *testing.T) {
	data := `{"name":"gh","provider":"fake","base_url":"https://api.example.com","source":"ssh-agent://SHA256:abc",
		"presence":"piv-touch","allow_unverified":true,"repos":["o/*"],"params":{"app_id":1}}`
	var p secrets.Profile
	if err := json.Unmarshal([]byte(data), &p); err != nil {
		t.Fatal(err)
	}
	if p.Name != "gh" || p.Presence != secrets.PresencePIVTouch || !p.AllowUnverified || p.Repos[0] != "o/*" || string(p.Params) != `{"app_id":1}` {
		t.Errorf("profile = %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
}
