package test

import (
	"errors"
	"testing"

	"github.com/mikeschinkel/go-secrets"
)

func TestParseRepoPattern(t *testing.T) {
	valid := []struct{ in, want string }{
		{"mikeschinkel/go-secrets", "mikeschinkel/go-secrets"},
		{"MikeSchinkel/Go-*", "mikeschinkel/go-*"},
		{"mikeschinkel/*", "mikeschinkel/*"},
		{"*/*", "*/*"},
		{"mike*/x", "mike*/x"},
	}
	for _, tc := range valid {
		p, err := secrets.ParseRepoPattern(tc.in)
		if err != nil {
			t.Errorf("ParseRepoPattern(%q): %v", tc.in, err)
			continue
		}
		if p.String() != tc.want {
			t.Errorf("ParseRepoPattern(%q) = %q, want %q", tc.in, p.String(), tc.want)
		}
	}
	invalid := []string{"", "owner", "owner/", "/repo", "a/b/c", "*foo/bar", "a/b*c", "a/b?", "a/[b]", "a b/c", "**/x"}
	for _, in := range invalid {
		_, err := secrets.ParseRepoPattern(in)
		if !errors.Is(err, secrets.ErrInvalidRepoPattern) {
			t.Errorf("ParseRepoPattern(%q) err = %v, want ErrInvalidRepoPattern", in, err)
		}
	}
}

func TestRepoPatternMatches(t *testing.T) {
	cases := []struct {
		pattern, repo string
		want          bool
	}{
		{"mikeschinkel/go-secrets", "mikeschinkel/go-secrets", true},
		{"mikeschinkel/go-secrets", "MikeSchinkel/Go-Secrets", true},
		{"mikeschinkel/go-*", "mikeschinkel/go-secrets", true},
		{"mikeschinkel/go-*", "mikeschinkel/endless", false},
		{"mikeschinkel/*", "mikeschinkel/endless", true},
		{"*/*", "anyone/anything", true},
		{"mike*/x", "mikeschinkel/x", true},
		{"mike*/x", "bob/x", false},
		{"mikeschinkel/go-secrets", "mikeschinkel/go-secrets-extra", false},
	}
	for _, tc := range cases {
		p, err := secrets.ParseRepoPattern(tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Matches(tc.repo); got != tc.want {
			t.Errorf("%q.Matches(%q) = %v, want %v", tc.pattern, tc.repo, got, tc.want)
		}
	}
}

func TestRepoPatternCompare(t *testing.T) {
	// Each pair: the first is more specific than the second.
	moreSpecific := [][2]string{
		{"mikeschinkel/go-secrets", "mikeschinkel/go-*"}, // literal repo beats prefix
		{"mikeschinkel/go-sec*", "mikeschinkel/go-*"},    // longer prefix beats shorter
		{"mikeschinkel/go-*", "mikeschinkel/*"},          // any prefix beats bare *
		{"mikeschinkel/*", "mike*/go-secrets"},           // owner compared first
		{"mike*/*", "mi*/go-secrets"},                    // longer owner prefix wins
		{"mikeschinkel/go-secrets", "*/*"},               // literal beats everything
	}
	for _, pair := range moreSpecific {
		a, err := secrets.ParseRepoPattern(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		b, err := secrets.ParseRepoPattern(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if a.Compare(b) <= 0 || b.Compare(a) >= 0 {
			t.Errorf("want %q more specific than %q", pair[0], pair[1])
		}
	}
	a, _ := secrets.ParseRepoPattern("owner/go-*")
	b, _ := secrets.ParseRepoPattern("OWNER/GO-*")
	if a.Compare(b) != 0 {
		t.Errorf("identical patterns should rank the same")
	}
}

func TestRepoPatternOverlaps(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"o/go-*", "o/go-secrets", true},
		{"o/go-*", "o/gox", false},
		{"o/go-*", "o/go-s*", true},
		{"o/a", "o/b", false},
		{"o*/x", "other/x", true},
		{"*/*", "a/b", true},
		{"a/*", "b/*", false},
	}
	for _, tc := range cases {
		pa, err := secrets.ParseRepoPattern(tc.a)
		if err != nil {
			t.Fatal(err)
		}
		pb, err := secrets.ParseRepoPattern(tc.b)
		if err != nil {
			t.Fatal(err)
		}
		if got := pa.Overlaps(pb); got != tc.want {
			t.Errorf("%q.Overlaps(%q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
		if got := pb.Overlaps(pa); got != tc.want {
			t.Errorf("%q.Overlaps(%q) = %v, want %v", tc.b, tc.a, got, tc.want)
		}
	}
}

func TestSelectPicksMostSpecific(t *testing.T) {
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{
		profile("everything", "env://TOK_A", "*/*"),
		profile("owner", "env://TOK_B", "mikeschinkel/*"),
		profile("family", "env://TOK_C", "mikeschinkel/go-*", "other/x"),
		profile("exact", "env://TOK_D", "mikeschinkel/go-secrets"),
	}})
	cases := map[string]string{
		"mikeschinkel/go-secrets": "exact",
		"mikeschinkel/go-dt":      "family",
		"mikeschinkel/endless":    "owner",
		"someone/else":            "everything",
		"other/x":                 "family",
	}
	for repo, want := range cases {
		p, err := f.broker.Select(fakeProvider, "", repo)
		if err != nil {
			t.Errorf("Select(%q): %v", repo, err)
			continue
		}
		if p.Name != want {
			t.Errorf("Select(%q) = %q, want %q", repo, p.Name, want)
		}
	}
}

func TestSelectFiltersByProviderAndHost(t *testing.T) {
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{
		profile("default-host", "env://TOK_A", "o/*"),
		func() secrets.Profile {
			p := profile("other-host", "env://TOK_B", "o/r")
			p.BaseURL = "https://ghe.example.com/api/v3/"
			return p
		}(),
	}})
	p, err := f.broker.Select(fakeProvider, "", "o/r")
	if err != nil || p.Name != "default-host" {
		t.Errorf("default host: got %q, %v", p.Name, err)
	}
	p, err = f.broker.Select(fakeProvider, "HTTPS://GHE.example.com/api/v3", "o/r")
	if err != nil || p.Name != "other-host" {
		t.Errorf("other host: got %q, %v", p.Name, err)
	}
	_, err = f.broker.Select(fakeProvider, "", "x/y")
	if !errors.Is(err, secrets.ErrNoProfile) {
		t.Errorf("unserved repo: err = %v, want ErrNoProfile", err)
	}
	_, err = f.broker.Select("nobody", "", "o/r")
	if !errors.Is(err, secrets.ErrNoMinter) {
		t.Errorf("unknown provider: err = %v, want ErrNoMinter", err)
	}
}

func TestSelectRefusesTie(t *testing.T) {
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{
		profile("first", "env://TOK_A", "mikeschinkel/go-*"),
		profile("second", "env://TOK_B", "MikeSchinkel/Go-*"),
	}})
	_, err := f.broker.Select(fakeProvider, "", "mikeschinkel/go-secrets")
	if !errors.Is(err, secrets.ErrProfileTie) {
		t.Fatalf("err = %v, want ErrProfileTie", err)
	}
	meta := secrets.ErrMeta(err)
	var named string
	for _, kv := range meta {
		if kv.Key() == "profiles" {
			named, _ = kv.Value().(string)
		}
	}
	if named != "first,second" {
		t.Errorf("tie names %q, want first,second", named)
	}
}

func TestCheckProfiles(t *testing.T) {
	f := newBroker(t, secrets.BrokerArgs{Profiles: []secrets.Profile{
		profile("a", "env://TOK_A", "o/go-*"),
		profile("b", "env://TOK_B", "o/go-*"),
		profile("c", "env://TOK_C", "o/go-secrets"),
		profile("d", "env://TOK_D", "p/*"),
	}})
	findings := f.broker.CheckProfiles()
	want := []secrets.Finding{
		{Kind: secrets.FindingTie, Profiles: [2]string{"a", "b"}, Patterns: [2]string{"o/go-*", "o/go-*"}},
		{Kind: secrets.FindingOverlap, Profiles: [2]string{"a", "c"}, Patterns: [2]string{"o/go-*", "o/go-secrets"}, Winner: "c"},
		{Kind: secrets.FindingOverlap, Profiles: [2]string{"b", "c"}, Patterns: [2]string{"o/go-*", "o/go-secrets"}, Winner: "c"},
	}
	if len(findings) != len(want) {
		t.Fatalf("findings = %+v, want %d", findings, len(want))
	}
	for i, w := range want {
		got := findings[i]
		if got.Kind != w.Kind || got.Profiles != w.Profiles || got.Patterns != w.Patterns || got.Winner != w.Winner {
			t.Errorf("finding %d = %+v, want %+v", i, got, w)
		}
		if got.Provider != fakeProvider || got.BaseURL != f.api.server.URL {
			t.Errorf("finding %d provider/host = %q %q", i, got.Provider, got.BaseURL)
		}
	}
}
