package secrets

import (
	"io"
	"net/http"
	"os"
	"time"

	"github.com/mikeschinkel/go-dt"
)

// DefaultRevokeTimeout bounds Lease.Release when BrokerArgs.RevokeTimeout is
// zero.
const DefaultRevokeTimeout = 10 * time.Second

// BrokerArgs configures a Broker.
type BrokerArgs struct {
	// Profiles are the caller's parsed profiles.
	Profiles []Profile
	// Minters are the providers available; one per provider.
	Minters []Minter
	// Gate, when set, runs before any source is touched and may refuse a mint.
	Gate Gate
	// HTTPClient is handed to minters, which mint and revoke through it; nil
	// means http.DefaultClient.
	HTTPClient *http.Client
	// OpPath is the op binary for op:// sources; empty means op on PATH.
	OpPath dt.Filepath
	// Stdin is a helper's stdin; nil means os.Stdin.
	Stdin io.Reader
	// Stderr is a helper's stderr; nil means os.Stderr.
	Stderr io.Writer
	// RevokeTimeout bounds Lease.Release; zero means DefaultRevokeTimeout.
	RevokeTimeout time.Duration
}

// Broker resolves profiles' sources and mints narrow credentials from them.
// It stores nothing and prints nothing.
type Broker struct {
	profiles      []brokerProfile
	minters       map[string]Minter
	gate          Gate
	httpClient    *http.Client
	opPath        dt.Filepath
	stdin         io.Reader
	stderr        io.Writer
	revokeTimeout time.Duration
}

// brokerProfile is a validated profile with its parsed parts.
type brokerProfile struct {
	profile  Profile
	baseURL  string
	source   Source
	patterns []RepoPattern
}

// NewBroker validates every profile, including through its provider's
// Minter.ValidateProfile, and returns a broker. Profiles that tie for some
// repo are accepted here, so that CheckProfiles can list them; Mint refuses
// the tie for the repo it affects.
func NewBroker(args BrokerArgs) (b *Broker, err error) {
	var minter Minter
	var profile Profile
	var bp brokerProfile
	var names map[string]bool

	b = &Broker{
		minters:       make(map[string]Minter, len(args.Minters)),
		gate:          args.Gate,
		httpClient:    args.HTTPClient,
		opPath:        args.OpPath,
		stdin:         args.Stdin,
		stderr:        args.Stderr,
		revokeTimeout: args.RevokeTimeout,
	}
	b.applyDefaults()
	for _, minter = range args.Minters {
		if b.minters[minter.Provider()] != nil {
			err = NewErr(ErrDuplicateMinter, "provider", minter.Provider())
			goto end
		}
		b.minters[minter.Provider()] = minter
	}
	names = make(map[string]bool, len(args.Profiles))
	for _, profile = range args.Profiles {
		if names[profile.Name] {
			err = NewErr(ErrDuplicateProfile, "profile", profile.Name)
			goto end
		}
		names[profile.Name] = true
		bp, err = b.prepareProfile(profile)
		if err != nil {
			goto end
		}
		b.profiles = append(b.profiles, bp)
	}

end:
	if err != nil {
		b = nil
		err = WithErr(err, ErrBroker)
	}
	return b, err
}

func (b *Broker) applyDefaults() {
	if b.httpClient == nil {
		b.httpClient = http.DefaultClient
	}
	if b.stdin == nil {
		b.stdin = os.Stdin
	}
	if b.stderr == nil {
		b.stderr = os.Stderr
	}
	if b.revokeTimeout == 0 {
		b.revokeTimeout = DefaultRevokeTimeout
	}
}

// prepareProfile validates a profile and parses its source, patterns and
// effective base URL.
func (b *Broker) prepareProfile(profile Profile) (bp brokerProfile, err error) {
	var minter Minter
	var pattern string
	var parsed RepoPattern

	err = profile.Validate()
	if err != nil {
		goto end
	}
	minter = b.minters[profile.Provider]
	if minter == nil {
		err = NewErr(ErrNoMinter, "provider", profile.Provider)
		goto end
	}
	err = minter.ValidateProfile(profile)
	if err != nil {
		err = NewErr(ErrInvalidProfile, err)
		goto end
	}
	bp.profile = profile
	bp.baseURL, err = b.effectiveBaseURL(profile.Provider, profile.BaseURL)
	if err != nil {
		goto end
	}
	bp.source, err = ParseSource(profile.Source)
	if err != nil {
		goto end
	}
	for _, pattern = range profile.Repos {
		parsed, err = ParseRepoPattern(pattern)
		if err != nil {
			goto end
		}
		bp.patterns = append(bp.patterns, parsed)
	}

end:
	if err != nil {
		err = WithErr(err, ErrProfile, "profile", profile.Name)
	}
	return bp, err
}

// effectiveBaseURL normalizes baseURL, or the provider's default when it is
// empty.
func (b *Broker) effectiveBaseURL(provider, baseURL string) (normalized string, err error) {
	minter := b.minters[provider]
	if minter == nil {
		err = NewErr(ErrNoMinter, "provider", provider)
		goto end
	}
	if baseURL == "" {
		baseURL = minter.DefaultBaseURL()
	}
	normalized, err = normalizeBaseURL(baseURL)

end:
	return normalized, err
}
