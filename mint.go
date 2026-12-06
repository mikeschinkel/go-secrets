package secrets

import (
	"context"
)

// MintArgs names what an operation needs: one repo and every capability.
type MintArgs struct {
	// Provider names the provider, matching Profile.Provider.
	Provider string
	// BaseURL is the provider's API base URL; empty means the minter's default.
	BaseURL string
	// Repo is the one repo, owner/repo, the operation targets.
	Repo string
	// Capabilities lists every capability the operation needs, so that one
	// signature (one presence prompt) serves them all.
	Capabilities []Capability
}

// Mint selects the profile for the repo, runs the caller's gate, resolves the
// profile's source and mints one credential per capability. A signer source
// goes through the provider's minter once, for every capability. A static
// token is passed through without the minter, flagged as an unminted,
// unrevocable full master. The caller must Release the lease on every exit
// path.
func (b *Broker) Mint(ctx context.Context, args MintArgs) (lease *Lease, err error) {
	var bp *brokerProfile
	var m *material
	var creds []*Credential
	var report Report

	err = validateMintArgs(args)
	if err != nil {
		goto end
	}
	bp, err = b.selectProfile(args.Provider, args.BaseURL, args.Repo)
	if err != nil {
		goto end
	}
	report = newReport(bp, args)
	if !bp.profile.AllowUnverified {
		err = NewErr(ErrUnverifiedSource, "presence", string(bp.profile.Presence))
		goto end
	}
	err = b.runGate(ctx, report)
	if err != nil {
		goto end
	}
	m, err = b.resolveSource(ctx, bp.source)
	if err != nil {
		goto end
	}
	report.MaterialKind = m.kind
	report.AgentSocket = m.agentSocket
	report.OpPath = m.opPath
	creds, err = b.credentialsFrom(ctx, bp, m, args)
	err = combine(err, m.close())
	if err != nil {
		goto end
	}
	if m.kind == MaterialStaticToken {
		report.Flags = append(report.Flags, FlagStaticToken, FlagFullMaster, FlagUnminted, FlagUnrevocable)
	}
	lease = newLease(report, creds, b.minters[bp.profile.Provider], b.httpClient, b.revokeTimeout)

end:
	if err != nil {
		err = WithErr(err, ErrMint, "provider", args.Provider, "repo", args.Repo)
	}
	return lease, err
}

// validateMintArgs refuses a request a provider could read as wider than
// asked: an empty repo, no capabilities, a capability with no permissions, or
// two capabilities with one name.
func validateMintArgs(args MintArgs) (err error) {
	var c Capability
	var names map[string]bool
	var permission, level string

	err = validateRepo(args.Repo)
	if err != nil {
		goto end
	}
	if len(args.Capabilities) == 0 {
		err = NewErr(ErrInvalidMintRequest, "field", "capabilities")
		goto end
	}
	names = make(map[string]bool, len(args.Capabilities))
	for _, c = range args.Capabilities {
		if c.Name == "" || names[c.Name] || len(c.Permissions) == 0 {
			err = NewErr(ErrInvalidMintRequest, "capability", c.Name)
			goto end
		}
		names[c.Name] = true
		for permission, level = range c.Permissions {
			if permission == "" || level == "" {
				err = NewErr(ErrInvalidMintRequest, "capability", c.Name, "permission", permission)
				goto end
			}
		}
	}

end:
	return err
}

func newReport(bp *brokerProfile, args MintArgs) (r Report) {
	var c Capability

	r = Report{
		Profile:    bp.profile.Name,
		Provider:   bp.profile.Provider,
		BaseURL:    bp.baseURL,
		Repo:       args.Repo,
		SourceURI:  bp.source.String(),
		SourceKind: bp.source.Kind(),
		Presence:   bp.profile.Presence,
		Verified:   false,
		Flags:      []Flag{FlagUnverified},
	}
	for _, c = range args.Capabilities {
		r.Capabilities = append(r.Capabilities, c.Name)
	}
	return r
}

func (b *Broker) runGate(ctx context.Context, r Report) (err error) {
	if b.gate == nil {
		goto end
	}
	err = b.gate(ctx, GateRequest{
		Profile:      r.Profile,
		Provider:     r.Provider,
		BaseURL:      r.BaseURL,
		Repo:         r.Repo,
		Capabilities: r.Capabilities,
		SourceKind:   r.SourceKind,
		Presence:     r.Presence,
	})
	if err != nil {
		err = NewErr(ErrGateRefused, err)
	}

end:
	return err
}

// credentialsFrom mints through the provider's minter for a signer, or passes
// a static token through.
func (b *Broker) credentialsFrom(ctx context.Context, bp *brokerProfile, m *material, args MintArgs) (creds []*Credential, err error) {
	if m.kind == MaterialStaticToken {
		creds, err = staticCredentials(bp, m.token, args)
		goto end
	}
	creds, err = b.mintWith(ctx, bp, m.signer, args)

end:
	return creds, err
}

func staticCredentials(bp *brokerProfile, token string, args MintArgs) (creds []*Credential, err error) {
	var c Capability
	var cred *Credential

	for _, c = range args.Capabilities {
		cred, err = NewCredential(CredentialArgs{
			Token:      token,
			BaseURL:    bp.baseURL,
			Capability: c.Name,
			Repo:       args.Repo,
		})
		if err != nil {
			creds = nil
			goto end
		}
		creds = append(creds, cred)
	}

end:
	return creds, err
}

// mintWith calls the minter once for every capability. If minting fails, or
// the minter returns credentials that do not match the capabilities one for
// one, every credential it returned is revoked, through the broker's client,
// before the error is returned.
func (b *Broker) mintWith(ctx context.Context, bp *brokerProfile, signer Signer, args MintArgs) (creds []*Credential, err error) {
	minter := b.minters[bp.profile.Provider]
	creds, err = minter.Mint(ctx, MintRequest{
		Profile:      bp.profile,
		BaseURL:      bp.baseURL,
		Repo:         args.Repo,
		Capabilities: args.Capabilities,
		Signer:       signer,
		HTTPClient:   b.httpClient,
	})
	if err == nil {
		err = matchCapabilities(creds, args.Capabilities)
	}
	if err != nil {
		err = combine(err, revokeAll(ctx, minter, b.httpClient, creds, b.revokeTimeout))
		creds = nil
	}
	return creds, err
}

// matchCapabilities checks that creds holds exactly one minted credential per
// capability, for the capability's name.
func matchCapabilities(creds []*Credential, caps []Capability) (err error) {
	var byName map[string]int
	var cred *Credential
	var c Capability

	if len(creds) != len(caps) {
		err = NewErr(ErrMintMismatch, "returned", len(creds), "requested", len(caps))
		goto end
	}
	byName = make(map[string]int, len(creds))
	for _, cred = range creds {
		if cred == nil || !cred.Minted() {
			err = NewErr(ErrMintMismatch)
			goto end
		}
		byName[cred.Capability()]++
	}
	for _, c = range caps {
		if byName[c.Name] != 1 {
			err = NewErr(ErrMintMismatch, "capability", c.Name)
			goto end
		}
	}

end:
	return err
}

// combine joins two errors, either of which may be nil.
func combine(err, other error) error {
	return CombineErrs([]error{err, other})
}
