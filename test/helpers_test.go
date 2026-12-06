package test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mikeschinkel/go-secrets"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const fakeProvider = "fake"

// fakeAPI stands in for a provider's API. It is the only place tests see
// tokens: it records the Authorization of every request it receives.
type fakeAPI struct {
	server *httptest.Server

	mu      sync.Mutex
	auths   []string
	revoked []string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	api := &fakeAPI{}
	api.server = httptest.NewServer(http.HandlerFunc(api.handle))
	t.Cleanup(api.server.Close)
	return api
}

// newFakeTLSAPI serves the fake API over TLS with a certificate only its own
// server.Client() trusts, as a provider behind a private CA would be: a request
// through http.DefaultTransport fails verification.
func newFakeTLSAPI(t *testing.T) *fakeAPI {
	t.Helper()
	api := &fakeAPI{}
	api.server = httptest.NewUnstartedServer(http.HandlerFunc(api.handle))
	// A refused handshake is the point of some tests; keep it out of the log.
	api.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	api.server.StartTLS()
	t.Cleanup(api.server.Close)
	return api
}

func (a *fakeAPI) handle(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	auth := r.Header.Get("Authorization")
	a.auths = append(a.auths, auth)
	if r.Method == http.MethodDelete && r.URL.Path == "/installation/token" {
		a.revoked = append(a.revoked, strings.TrimPrefix(auth, "Bearer "))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *fakeAPI) Auths() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.auths...)
}

func (a *fakeAPI) Revoked() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.revoked...)
}

// fakeMinter mints tokens named tok-<capability>-<n> and revokes them with a
// DELETE through the broker's client, its transport wrapped by the
// credential's own.
type fakeMinter struct {
	api *fakeAPI

	mu            sync.Mutex
	mintCalls     int
	requests      []secrets.MintRequest
	signatures    [][]byte
	failAfter     int // mint this many credentials, then fail; -1 never
	revokeErr     error
	revokeCtxErrs []error
	serial        int
}

const signingInput = "header.payload"

func newFakeMinter(api *fakeAPI) *fakeMinter {
	return &fakeMinter{api: api, failAfter: -1}
}

func (m *fakeMinter) Provider() string       { return fakeProvider }
func (m *fakeMinter) DefaultBaseURL() string { return m.api.server.URL }

func (m *fakeMinter) ValidateProfile(p secrets.Profile) error {
	if strings.Contains(string(p.Params), "invalid") {
		return errors.New("fake: invalid params")
	}
	return nil
}

func (m *fakeMinter) Mint(ctx context.Context, req secrets.MintRequest) ([]*secrets.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mintCalls++
	m.requests = append(m.requests, req)
	sig, err := req.Signer.Sign(ctx, secrets.RS256, []byte(signingInput))
	if err != nil {
		return nil, err
	}
	m.signatures = append(m.signatures, sig)
	var creds []*secrets.Credential
	for i, c := range req.Capabilities {
		if m.failAfter >= 0 && i == m.failAfter {
			return creds, errors.New("fake: mint failed")
		}
		m.serial++
		cred, err := secrets.NewCredential(secrets.CredentialArgs{
			Token:      fmt.Sprintf("tok-%s-%d", c.Name, m.serial),
			BaseURL:    req.BaseURL,
			Capability: c.Name,
			Repo:       req.Repo,
			ExpiresAt:  time.Now().Add(time.Hour),
			Minted:     true,
		})
		if err != nil {
			return creds, err
		}
		creds = append(creds, cred)
	}
	return creds, nil
}

func (m *fakeMinter) Revoke(ctx context.Context, req secrets.RevokeRequest) error {
	m.mu.Lock()
	m.revokeCtxErrs = append(m.revokeCtxErrs, ctx.Err())
	revokeErr := m.revokeErr
	m.mu.Unlock()
	if revokeErr != nil {
		return revokeErr
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, req.Credential.BaseURL()+"/installation/token", nil)
	if err != nil {
		return err
	}
	client := *req.HTTPClient
	client.Transport = req.Credential.Transport(req.HTTPClient.Transport)
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	if err := resp.Body.Close(); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("fake: revoke status %d", resp.StatusCode)
	}
	return nil
}

func (m *fakeMinter) MintCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mintCalls
}

var (
	trigger = secrets.Capability{Name: "trigger", Permissions: map[string]string{"actions": "write"}}
	watch   = secrets.Capability{Name: "watch", Permissions: map[string]string{"actions": "read"}}
)

// profile returns a valid profile for the fake provider.
func profile(name, source string, repos ...string) secrets.Profile {
	return secrets.Profile{
		Name:            name,
		Provider:        fakeProvider,
		Source:          source,
		Presence:        secrets.PresenceConfirm,
		AllowUnverified: true,
		Repos:           repos,
	}
}

type brokerFixture struct {
	api    *fakeAPI
	minter *fakeMinter
	broker *secrets.Broker
}

func newBroker(t *testing.T, args secrets.BrokerArgs) brokerFixture {
	t.Helper()
	api := newFakeAPI(t)
	minter := newFakeMinter(api)
	args.Minters = append(args.Minters, minter)
	if args.Stderr == nil {
		args.Stderr = &strings.Builder{}
	}
	b, err := secrets.NewBroker(args)
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}
	return brokerFixture{api: api, minter: minter, broker: b}
}

// writeFile writes content with mode into dir and returns its path.
func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeScript writes an executable sh script.
func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	return writeFile(t, dir, name, "#!/bin/sh\n"+body+"\n", 0o700)
}

// testAgent serves an in-memory ssh-agent on a Unix socket. The socket lives
// under /tmp because macOS limits socket paths to 104 bytes.
type testAgent struct {
	socket  string
	keyring agent.Agent
}

func startAgent(t *testing.T, keys ...any) *testAgent {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	ta := &testAgent{socket: filepath.Join(dir, "a.sock"), keyring: agent.NewKeyring()}
	for _, k := range keys {
		if err := ta.keyring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("unix", ta.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Error(err)
		}
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				// ServeAgent returns io.EOF when the client hangs up.
				if err := agent.ServeAgent(ta.keyring, conn); err != nil {
					return
				}
			}()
		}
	}()
	return ta
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func fingerprint(t *testing.T, key crypto.Signer) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(pub)
}

// mustNotContain fails if any of secretsToHide appears in text.
func mustNotContain(t *testing.T, what, text string, secretsToHide ...string) {
	t.Helper()
	for _, s := range secretsToHide {
		if strings.Contains(text, s) {
			t.Errorf("%s contains %q: %s", what, s, text)
		}
	}
}

func jsonString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
