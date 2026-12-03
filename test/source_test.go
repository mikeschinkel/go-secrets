package test

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mikeschinkel/go-dt"
	"github.com/mikeschinkel/go-secrets"
	"golang.org/x/crypto/ssh"
)

func TestParseSource(t *testing.T) {
	valid := map[string]secrets.SourceKind{
		"ssh-agent://SHA256:abc/def+ghi":                secrets.SourceSSHAgent,
		"ssh-agent://SHA256:abc?socket=/tmp/agent.sock": secrets.SourceSSHAgent,
		"file:///etc/secret":                            secrets.SourceFile,
		"env://MY_TOKEN":                                secrets.SourceEnv,
		"cmd:///usr/local/bin/pass?show+github/app":     secrets.SourceCmd,
		"cmd:///usr/local/bin/helper":                   secrets.SourceCmd,
		"op://Private/GitHub App/private key":           secrets.SourceOnePassword,
	}
	for uri, kind := range valid {
		s, err := secrets.ParseSource(uri)
		if err != nil {
			t.Errorf("ParseSource(%q): %v", uri, err)
			continue
		}
		if s.Kind() != kind || s.String() != uri {
			t.Errorf("ParseSource(%q) = %q %q", uri, s.Kind(), s.String())
		}
	}
	refused := map[string]error{
		"keychain://github":                      secrets.ErrSourceNotSupported,
		"vault://secret/x":                       secrets.ErrUnknownSourceScheme,
		"no-scheme":                              secrets.ErrInvalidSource,
		"ssh-agent://MD5:aa:bb":                  secrets.ErrInvalidSource,
		"ssh-agent://SHA256:":                    secrets.ErrInvalidSource,
		"ssh-agent://SHA256:abc?socket=rel.sock": secrets.ErrPathNotAbsolute,
		"ssh-agent://SHA256:abc?other=1":         secrets.ErrInvalidSource,
		"file://relative/path":                   secrets.ErrInvalidSource,
		"file:///etc/secret?x=1":                 secrets.ErrInvalidSource,
		"env://GH_TOKEN":                         secrets.ErrRefusedVariable,
		"env://GITHUB_TOKEN":                     secrets.ErrRefusedVariable,
		"env://github_token":                     secrets.ErrRefusedVariable,
		"env://BAD-NAME":                         secrets.ErrInvalidSource,
		"cmd://pass?show":                        secrets.ErrPathNotAbsolute,
		"op://":                                  secrets.ErrInvalidSource,
	}
	for uri, want := range refused {
		_, err := secrets.ParseSource(uri)
		if !errors.Is(err, want) {
			t.Errorf("ParseSource(%q) err = %v, want %v", uri, err, want)
		}
		if err != nil && !errors.Is(err, secrets.ErrSource) {
			t.Errorf("ParseSource(%q) err lacks ErrSource", uri)
		}
	}
}

func TestNewBrokerRefusesKeychainProfile(t *testing.T) {
	api := newFakeAPI(t)
	_, err := secrets.NewBroker(secrets.BrokerArgs{
		Minters:  []secrets.Minter{newFakeMinter(api)},
		Profiles: []secrets.Profile{profile("kc", "keychain://github", "o/r")},
	})
	if !errors.Is(err, secrets.ErrSourceNotSupported) {
		t.Errorf("err = %v, want ErrSourceNotSupported", err)
	}
}

func TestEnvSourceStaticToken(t *testing.T) {
	t.Setenv("E2730_TOKEN", "  static-token-value\n")
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "env://E2730_TOKEN", "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err != nil {
		t.Fatal(err)
	}
	if f.minter.MintCalls() != 0 {
		t.Errorf("minter called %d times for a static token", f.minter.MintCalls())
	}
	r := lease.Report()
	if r.MaterialKind != secrets.MaterialStaticToken || r.SourceKind != secrets.SourceEnv || r.SourceURI != "env://E2730_TOKEN" {
		t.Errorf("report = %+v", r)
	}
	for _, flag := range []secrets.Flag{secrets.FlagUnverified, secrets.FlagStaticToken, secrets.FlagFullMaster, secrets.FlagUnminted, secrets.FlagUnrevocable} {
		if !r.HasFlag(flag) {
			t.Errorf("report lacks flag %q", flag)
		}
	}
	cred, err := lease.Credential("trigger")
	if err != nil {
		t.Fatal(err)
	}
	if cred.Minted() {
		t.Errorf("static credential reports Minted")
	}
	callAPI(t, cred)
	if got := f.api.Auths(); len(got) != 1 || got[0] != "Bearer static-token-value" {
		t.Errorf("server saw %q", got)
	}
	if err := lease.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.api.Revoked()) != 0 {
		t.Errorf("static token was revoked")
	}
}

func TestEnvSourceMissingVariable(t *testing.T) {
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "env://E2730_UNSET_VARIABLE", "o/*")}})
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if !errors.Is(err, secrets.ErrEmptySecret) {
		t.Errorf("err = %v, want ErrEmptySecret", err)
	}
}

func TestNeverReadsGitHubTokenVariables(t *testing.T) {
	t.Setenv("GH_TOKEN", "gh-token-from-env")
	t.Setenv("GITHUB_TOKEN", "github-token-from-env")
	t.Setenv("SSH_AUTH_SOCK", "")
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "ssh-agent://SHA256:nothing", "o/*")}})
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if !errors.Is(err, secrets.ErrAgentUnavailable) {
		t.Errorf("err = %v, want ErrAgentUnavailable with no fallback", err)
	}
	mustNotContain(t, "error", err.Error(), "gh-token-from-env", "github-token-from-env")
}

func TestFileSource(t *testing.T) {
	dir := t.TempDir()
	open := writeFile(t, dir, "open.txt", "file-token", 0o644)
	closed := writeFile(t, dir, "closed.txt", "file-token\n", 0o600)
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{
		profile("open", "file://"+filepath.ToSlash(open), "open/*"),
		profile("closed", "file://"+filepath.ToSlash(closed), "closed/*"),
	}})
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "open/r", Capabilities: []secrets.Capability{trigger}})
	if !errors.Is(err, secrets.ErrFileTooOpen) {
		t.Errorf("open file: err = %v, want ErrFileTooOpen", err)
	}
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "closed/r", Capabilities: []secrets.Capability{trigger}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	if lease.Report().SourceKind != secrets.SourceFile {
		t.Errorf("report = %+v", lease.Report())
	}
}

func TestCmdSourceDecodesArguments(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.txt")
	t.Setenv("E2730_ARGS_FILE", argsFile)
	script := writeScript(t, dir, "helper.sh", `printf '%s\n' "$@" > "$E2730_ARGS_FILE"; echo cmd-token`)
	uri := "cmd://" + filepath.ToSlash(script) + "?a%20b+c%2Bd+plain/path+key=value"
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", uri, "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	want := []string{"a b", "c+d", "plain/path", "key=value"}
	if !slices.Equal(got, want) {
		t.Errorf("args = %q, want %q", got, want)
	}
	cred, err := lease.Credential("trigger")
	if err != nil {
		t.Fatal(err)
	}
	callAPI(t, cred)
	if a := f.api.Auths(); len(a) != 1 || a[0] != "Bearer cmd-token" {
		t.Errorf("server saw %q", a)
	}
}

func TestCmdSourceFailureHidesStdout(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "fail.sh", `echo SECRET-STDOUT-VALUE; echo helper-complaint >&2; exit 3`)
	var stderr strings.Builder
	f := newBroker(t, secrets.BrokerArgs{
		Stderr:   &stderr,
		Profiles: []secrets.Profile{profile("p", "cmd://"+filepath.ToSlash(script), "o/*")},
	})
	_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if !errors.Is(err, secrets.ErrHelperFailed) {
		t.Fatalf("err = %v, want ErrHelperFailed", err)
	}
	mustNotContain(t, "error", err.Error(), "SECRET-STDOUT-VALUE")
	if !strings.Contains(err.Error(), "3") {
		t.Errorf("error lacks exit code: %v", err)
	}
	if !strings.Contains(stderr.String(), "helper-complaint") {
		t.Errorf("helper stderr did not reach the broker's stderr: %q", stderr.String())
	}
}

func TestCmdSourcePassesStdin(t *testing.T) {
	dir := t.TempDir()
	script := writeScript(t, dir, "echo-stdin.sh", `read line; echo "$line"`)
	f := newBroker(t, secrets.BrokerArgs{
		Stdin:    strings.NewReader("typed-token\n"),
		Profiles: []secrets.Profile{profile("p", "cmd://"+filepath.ToSlash(script), "o/*")},
	})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	cred, err := lease.Credential("trigger")
	if err != nil {
		t.Fatal(err)
	}
	callAPI(t, cred)
	if a := f.api.Auths(); len(a) != 1 || a[0] != "Bearer typed-token" {
		t.Errorf("server saw %q", a)
	}
}

func TestOpSource(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.txt")
	t.Setenv("E2730_ARGS_FILE", argsFile)
	op := writeScript(t, dir, "op", `printf '%s\n' "$@" > "$E2730_ARGS_FILE"; echo op-token`)
	uri := "op://Private/GitHub App/credential"
	f := newBroker(t, secrets.BrokerArgs{OpPath: dt.Filepath(op), Profiles: []secrets.Profile{profile("p", uri, "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	if lease.Report().OpPath != dt.Filepath(op) {
		t.Errorf("report OpPath = %q, want %q", lease.Report().OpPath, op)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != "read\n"+uri+"\n" {
		t.Errorf("op args = %q", got)
	}
}

func TestOpSourceFoundOnPath(t *testing.T) {
	dir := t.TempDir()
	op := writeScript(t, dir, "op", `echo op-token`)
	t.Setenv("PATH", dir)
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "op://v/i/f", "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	if lease.Report().OpPath != dt.Filepath(op) {
		t.Errorf("report OpPath = %q, want %q", lease.Report().OpPath, op)
	}
}

func TestPEMSourceSignsRS256InProcess(t *testing.T) {
	key := newRSAKey(t)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	path := writeFile(t, t.TempDir(), "app.pem", pemText, 0o600)
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "file://"+filepath.ToSlash(path), "o/*")}})
	lease, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger, watch}})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOK(t, lease)
	if lease.Report().MaterialKind != secrets.MaterialPrivateKey {
		t.Errorf("material = %q", lease.Report().MaterialKind)
	}
	if f.minter.MintCalls() != 1 || len(f.minter.signatures) != 1 {
		t.Fatalf("mint calls = %d", f.minter.MintCalls())
	}
	sum := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], f.minter.signatures[0]); err != nil {
		t.Errorf("signature does not verify as RS256: %v", err)
	}
}

func TestPEMSourceRefusals(t *testing.T) {
	dir := t.TempDir()
	edPEM, err := ssh.MarshalPrivateKey(newEd25519Key(t), "")
	if err != nil {
		t.Fatal(err)
	}
	encPEM, err := ssh.MarshalPrivateKeyWithPassphrase(newRSAKey(t), "", []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		content string
		want    error
	}{
		"ed25519":   {string(pem.EncodeToMemory(edPEM)), secrets.ErrKeyNotRSA},
		"encrypted": {string(pem.EncodeToMemory(encPEM)), secrets.ErrUnsupportedKey},
		"garbage":   {"-----BEGIN RSA PRIVATE KEY-----\nnot base64\n-----END RSA PRIVATE KEY-----\n", secrets.ErrUnsupportedKey},
		"multiword": {"two words", secrets.ErrInvalidToken},
	}
	for name, tc := range cases {
		path := writeFile(t, dir, name, tc.content, 0o600)
		f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{profile("p", "file://"+filepath.ToSlash(path), "o/*")}})
		_, err := f.broker.Mint(context.Background(), secrets.MintArgs{Provider: fakeProvider, Repo: "o/r", Capabilities: []secrets.Capability{trigger}})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}
