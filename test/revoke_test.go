package test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/mikeschinkel/go-secrets"
)

// newTLSBroker returns a broker whose only route to its fake API is the API's
// own client, passed as BrokerArgs.HTTPClient, so a revoke the API records
// proves it went through that client.
func newTLSBroker(t *testing.T, failAfter int) brokerFixture {
	t.Helper()
	rsaKey := newRSAKey(t)
	ta := startAgent(t, rsaKey)
	uri := "ssh-agent://" + fingerprint(t, rsaKey) + "?socket=" + ta.socket
	api := newFakeTLSAPI(t)
	minter := newFakeMinter(api)
	minter.failAfter = failAfter
	b, err := secrets.NewBroker(secrets.BrokerArgs{
		Profiles:   []secrets.Profile{profile("p", uri, "o/*")},
		Minters:    []secrets.Minter{minter},
		HTTPClient: api.server.Client(),
		Stderr:     &strings.Builder{},
	})
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}
	return brokerFixture{api: api, minter: minter, broker: b}
}

func TestReleaseRevokesThroughBrokerClient(t *testing.T) {
	f := newTLSBroker(t, -1)
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(context.Background()); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if got := f.api.Revoked(); len(got) != 2 {
		t.Errorf("revoked = %q, want both, through the broker's client", got)
	}
}

func TestPartialMintRevokesThroughBrokerClient(t *testing.T) {
	f := newTLSBroker(t, 1)
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err == nil {
		t.Fatal("want mint error")
	}
	if errors.Is(err, secrets.ErrRevoke) {
		t.Errorf("cleanup revoke failed: %v", err)
	}
	if got := f.api.Revoked(); len(got) != 1 || !strings.HasPrefix(got[0], "tok-trigger-") {
		t.Errorf("revoked = %q, want the one minted token, through the broker's client", got)
	}
}

// TestDefaultTransportCannotReachTLSAPI shows the TLS fake API proves the
// point: without the broker's client, a revoke fails verification.
func TestDefaultTransportCannotReachTLSAPI(t *testing.T) {
	api := newFakeTLSAPI(t)
	minter := newFakeMinter(api)
	cred, err := secrets.NewCredential(secrets.CredentialArgs{Token: "tok", BaseURL: api.server.URL, Capability: "trigger", Repo: "o/r", Minted: true})
	if err != nil {
		t.Fatal(err)
	}
	err = minter.Revoke(context.Background(), secrets.RevokeRequest{Credential: cred, HTTPClient: &http.Client{}})
	if err == nil {
		t.Fatal("revoke through the default transport reached the TLS API")
	}
	if got := api.Revoked(); len(got) != 0 {
		t.Errorf("revoked = %q, want none", got)
	}
}
