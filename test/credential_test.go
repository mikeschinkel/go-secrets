package test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mikeschinkel/go-secrets"
)

const secretToken = "ghs_SECRET_TOKEN_VALUE"

func newCred(t *testing.T, baseURL string, expiresAt time.Time) *secrets.Credential {
	t.Helper()
	cred, err := secrets.NewCredential(secrets.CredentialArgs{
		Token:      secretToken,
		BaseURL:    baseURL,
		Capability: "trigger",
		Repo:       "o/r",
		ExpiresAt:  expiresAt,
		Minted:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func TestTransportAuthorizesOnlyItsHost(t *testing.T) {
	api := newFakeAPI(t)
	other := newFakeAPI(t)
	cred := newCred(t, api.server.URL+"/api/v3/", time.Now().Add(time.Hour))
	client := &http.Client{Transport: cred.Transport(nil)}

	req, err := http.NewRequest(http.MethodGet, api.server.URL+"/api/v3/repos/o/r", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if got := api.Auths(); len(got) != 1 || got[0] != "Bearer "+secretToken {
		t.Errorf("own host saw %q", got)
	}
	if req.Header.Get("Authorization") != "" {
		t.Errorf("caller's request was given the Authorization header")
	}
	if resp.Request != req || resp.Request.Header.Get("Authorization") != "" {
		t.Errorf("response does not carry the caller's original request")
	}

	_, err = client.Get(other.server.URL + "/steal")
	if !errors.Is(err, secrets.ErrHostNotAllowed) {
		t.Errorf("other host: err = %v, want ErrHostNotAllowed", err)
	}
	if len(other.Auths()) != 0 {
		t.Errorf("other host received a request")
	}
	mustNotContain(t, "error", err.Error(), secretToken)
}

func TestTransportDoesNotFollowRedirectToOtherHost(t *testing.T) {
	other := newFakeAPI(t)
	redirector := httptest.NewServer(http.RedirectHandler(other.server.URL+"/landed", http.StatusFound))
	t.Cleanup(redirector.Close)
	cred := newCred(t, redirector.URL, time.Now().Add(time.Hour))
	_, err := (&http.Client{Transport: cred.Transport(nil)}).Get(redirector.URL + "/start")
	if !errors.Is(err, secrets.ErrHostNotAllowed) {
		t.Errorf("err = %v, want ErrHostNotAllowed on redirect", err)
	}
	if len(other.Auths()) != 0 {
		t.Errorf("redirect target received the token")
	}
}

func TestTransportRefusesExpired(t *testing.T) {
	api := newFakeAPI(t)
	cred := newCred(t, api.server.URL, time.Now().Add(-time.Second))
	_, err := (&http.Client{Transport: cred.Transport(nil)}).Get(api.server.URL)
	if !errors.Is(err, secrets.ErrCredentialExpired) {
		t.Errorf("err = %v, want ErrCredentialExpired", err)
	}
	if len(api.Auths()) != 0 {
		t.Errorf("expired credential reached the server")
	}
}

func TestNewCredentialRefusals(t *testing.T) {
	cases := map[string]secrets.CredentialArgs{
		"empty token":      {BaseURL: "https://api.example.com", Capability: "c"},
		"token with space": {Token: "a b", BaseURL: "https://api.example.com", Capability: "c"},
		"token with CRLF":  {Token: "a\r\nX-Evil: 1", BaseURL: "https://api.example.com", Capability: "c"},
		"no capability":    {Token: "t", BaseURL: "https://api.example.com"},
		"no base url":      {Token: "t", Capability: "c"},
	}
	for name, args := range cases {
		_, err := secrets.NewCredential(args)
		if err == nil {
			t.Errorf("%s: want error", name)
			continue
		}
		mustNotContain(t, name+" error", err.Error(), "X-Evil")
	}
	// Stateless installation tokens have no fixed length.
	_, err := secrets.NewCredential(secrets.CredentialArgs{Token: "ghs_123_" + string(bytes.Repeat([]byte("x"), 900)), BaseURL: "https://api.example.com", Capability: "c"})
	if err != nil {
		t.Errorf("long token refused: %v", err)
	}
}

func TestCredentialNeverRendersToken(t *testing.T) {
	cred := newCred(t, "https://api.example.com", time.Now().Add(time.Hour))
	renderings := map[string]string{
		"%v":             fmt.Sprintf("%v", cred),
		"%+v":            fmt.Sprintf("%+v", cred),
		"%#v":            fmt.Sprintf("%#v", cred),
		"%s":             fmt.Sprintf("%s", cred),
		"%q":             fmt.Sprintf("%q", cred),
		"%x":             fmt.Sprintf("%x", cred),
		"String":         cred.String(),
		"json":           jsonString(t, cred),
		"json in struct": jsonString(t, struct{ C *secrets.Credential }{cred}),
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("minted", "cred", cred)
	renderings["slog"] = logged.String()
	for name, text := range renderings {
		mustNotContain(t, name, text, secretToken)
		if name != "slog" && !bytes.Contains([]byte(text), []byte("trigger")) {
			t.Errorf("%s does not name the capability: %s", name, text)
		}
	}
	if !bytes.Contains(logged.Bytes(), []byte("trigger")) {
		t.Errorf("slog output does not name the capability: %s", logged.String())
	}
}

func TestRedactHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+secretToken)
	h.Set("Proxy-Authorization", "Basic abc")
	h.Set("Accept", "application/json")
	out := secrets.RedactHeaders(h)
	if out.Get("Authorization") != "REDACTED" || out.Get("Proxy-Authorization") != "REDACTED" || out.Get("Accept") != "application/json" {
		t.Errorf("redacted = %v", out)
	}
	if h.Get("Authorization") != "Bearer "+secretToken {
		t.Errorf("RedactHeaders changed its input")
	}
}

func TestReleaseRevokesAfterSignalCancellation(t *testing.T) {
	rsaKey := newRSAKey(t)
	ta := startAgent(t, rsaKey)
	uri := "ssh-agent://" + fingerprint(t, rsaKey) + "?socket=" + ta.socket
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", uri, "o/*")}})
	ctx, cancel := context.WithCancel(context.Background())
	lease, err := f.broker.Mint(ctx, secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := lease.Credential("watch")
	if err != nil {
		t.Fatal(err)
	}
	cancel() // what signal.NotifyContext does on SIGINT
	if err := lease.Release(ctx); err != nil {
		t.Fatalf("Release after cancel: %v", err)
	}
	if got := f.api.Revoked(); len(got) != 2 {
		t.Errorf("revoked = %q, want both", got)
	}
	for i, ctxErr := range f.minter.revokeCtxErrs {
		if ctxErr != nil {
			t.Errorf("revoke %d ran under a cancelled context: %v", i, ctxErr)
		}
	}
	_, err = (&http.Client{Transport: cred.Transport(nil)}).Get(cred.BaseURL())
	if !errors.Is(err, secrets.ErrCredentialReleased) {
		t.Errorf("use after release: err = %v, want ErrCredentialReleased", err)
	}
	if _, err := lease.Credential("watch"); !errors.Is(err, secrets.ErrCredentialReleased) {
		t.Errorf("Credential after release: err = %v", err)
	}
	if err := lease.Release(context.Background()); err != nil {
		t.Errorf("second Release: %v", err)
	}
	if got := f.api.Revoked(); len(got) != 2 {
		t.Errorf("second Release revoked again: %q", got)
	}
}

func TestReleaseReportsEveryRevokeFailure(t *testing.T) {
	rsaKey := newRSAKey(t)
	ta := startAgent(t, rsaKey)
	uri := "ssh-agent://" + fingerprint(t, rsaKey) + "?socket=" + ta.socket
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", uri, "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err != nil {
		t.Fatal(err)
	}
	revokeErr := errors.New("provider said no")
	f.minter.revokeErr = revokeErr
	err = lease.Release(context.Background())
	if !errors.Is(err, secrets.ErrRevoke) || !errors.Is(err, revokeErr) {
		t.Fatalf("err = %v, want ErrRevoke wrapping the failure", err)
	}
	failed := map[string]bool{}
	for _, kv := range secrets.ErrMeta(err) {
		if kv.Key() == "capability" {
			failed[fmt.Sprint(kv.Value())] = true
		}
	}
	if !failed["trigger"] || !failed["watch"] {
		t.Errorf("failures named %v, want both capabilities", failed)
	}
}

func TestUnknownCapability(t *testing.T) {
	t.Setenv("E2730_TOKEN", "tok")
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "env://E2730_TOKEN", "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	if _, err := lease.Credential("deploy"); !errors.Is(err, secrets.ErrUnknownCapability) {
		t.Errorf("err = %v, want ErrUnknownCapability", err)
	}
}
