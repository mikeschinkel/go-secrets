package secrets

import (
	"strings"
)

// FindingKind says whether two profiles tie or overlap.
type FindingKind string

const (
	// FindingTie means two profiles serve some repo with equally specific
	// patterns, so Mint refuses that repo.
	FindingTie FindingKind = "tie"
	// FindingOverlap means two profiles serve some repo and the more
	// specific pattern wins.
	FindingOverlap FindingKind = "overlap"
)

// Finding reports two profiles that can both serve some repo. For an overlap,
// Winner names the profile whose pattern is more specific.
type Finding struct {
	Kind     FindingKind
	Provider string
	BaseURL  string
	Profiles [2]string
	Patterns [2]string
	Winner   string
}

// candidate is a profile's best pattern for one repo.
type candidate struct {
	profile *brokerProfile
	pattern RepoPattern
}

// Select returns the profile that serves repo for a provider and API base URL
// (empty means the provider's default): the one with the most specific
// matching pattern. An exact tie is refused with ErrProfileTie, naming the
// tied profiles.
func (b *Broker) Select(provider, baseURL, repo string) (profile Profile, err error) {
	var best *brokerProfile

	best, err = b.selectProfile(provider, baseURL, repo)
	if err != nil {
		goto end
	}
	profile = best.profile

end:
	return profile, err
}

func (b *Broker) selectProfile(provider, baseURL, repo string) (best *brokerProfile, err error) {
	var normalized string
	var winners []candidate

	err = validateRepo(repo)
	if err != nil {
		goto end
	}
	normalized, err = b.effectiveBaseURL(provider, baseURL)
	if err != nil {
		goto end
	}
	winners = b.bestCandidates(provider, normalized, repo)
	switch len(winners) {
	case 0:
		err = NewErr(ErrNoProfile)
	case 1:
		best = winners[0].profile
	default:
		err = NewErr(ErrProfileTie, "profiles", candidateNames(winners), "pattern", winners[0].pattern.String())
	}

end:
	if err != nil {
		err = WithErr(err, ErrProfile, "provider", provider, "repo", repo)
	}
	return best, err
}

// bestCandidates returns every profile whose best matching pattern ranks
// highest for repo; more than one means a tie.
func (b *Broker) bestCandidates(provider, baseURL, repo string) (winners []candidate) {
	var i int
	var bp *brokerProfile
	var c candidate
	var found bool
	var cmp int

	for i = range b.profiles {
		bp = &b.profiles[i]
		if bp.profile.Provider != provider || bp.baseURL != baseURL {
			continue
		}
		c, found = bestPattern(bp, repo)
		if !found {
			continue
		}
		if len(winners) > 0 {
			cmp = c.pattern.Compare(winners[0].pattern)
		}
		switch {
		case len(winners) == 0 || cmp > 0:
			winners = []candidate{c}
		case cmp == 0:
			winners = append(winners, c)
		}
	}
	return winners
}

// bestPattern returns the profile's most specific pattern that matches repo.
func bestPattern(bp *brokerProfile, repo string) (c candidate, found bool) {
	var pattern RepoPattern

	for _, pattern = range bp.patterns {
		if !pattern.Matches(repo) {
			continue
		}
		if found && pattern.Compare(c.pattern) <= 0 {
			continue
		}
		c = candidate{profile: bp, pattern: pattern}
		found = true
	}
	return c, found
}

func candidateNames(cs []candidate) string {
	var names []string
	var c candidate

	for _, c = range cs {
		names = append(names, c.profile.profile.Name)
	}
	return strings.Join(names, ",")
}

// CheckProfiles lists every tie and every overlap between the patterns of two
// profiles with the same provider and API base URL, for a caller's doctor or
// check command.
func (b *Broker) CheckProfiles() (findings []Finding) {
	var i, j int

	for i = range b.profiles {
		for j = i + 1; j < len(b.profiles); j++ {
			findings = append(findings, checkPair(&b.profiles[i], &b.profiles[j])...)
		}
	}
	return findings
}

func checkPair(a, c *brokerProfile) (findings []Finding) {
	var pa, pc RepoPattern
	var f Finding
	var cmp int

	if a.profile.Provider != c.profile.Provider || a.baseURL != c.baseURL {
		goto end
	}
	for _, pa = range a.patterns {
		for _, pc = range c.patterns {
			if !pa.Overlaps(pc) {
				continue
			}
			f = Finding{
				Kind:     FindingOverlap,
				Provider: a.profile.Provider,
				BaseURL:  a.baseURL,
				Profiles: [2]string{a.profile.Name, c.profile.Name},
				Patterns: [2]string{pa.String(), pc.String()},
			}
			cmp = pa.Compare(pc)
			switch {
			case cmp == 0:
				f.Kind = FindingTie
			case cmp > 0:
				f.Winner = a.profile.Name
			default:
				f.Winner = c.profile.Name
			}
			findings = append(findings, f)
		}
	}

end:
	return findings
}
