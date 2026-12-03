package secrets

import (
	"strings"
)

// RepoPattern matches repos written owner/repo. Each part is either a literal
// or a literal prefix ending in "*" (a bare "*" is the empty prefix). Matching
// ignores case.
type RepoPattern struct {
	text  string
	owner patternPart
	repo  patternPart
}

// patternPart is one side of owner/repo.
type patternPart struct {
	prefix   string
	wildcard bool
}

// ParseRepoPattern parses owner/repo where each part is a literal or a
// literal prefix ending in "*".
func ParseRepoPattern(s string) (p RepoPattern, err error) {
	var owner, repo string
	var found bool

	owner, repo, found = strings.Cut(strings.ToLower(strings.TrimSpace(s)), "/")
	if !found {
		err = NewErr(ErrInvalidRepoPattern, "pattern", s)
		goto end
	}
	p.owner, err = parsePatternPart(owner)
	if err != nil {
		goto end
	}
	p.repo, err = parsePatternPart(repo)
	if err != nil {
		goto end
	}
	p.text = owner + "/" + repo

end:
	if err != nil {
		err = WithErr(err, ErrInvalidRepoPattern, "pattern", s)
	}
	return p, err
}

// parsePatternPart parses a literal or a literal prefix ending in "*".
func parsePatternPart(s string) (part patternPart, err error) {
	if s == "" {
		err = NewErr(ErrInvalidRepoPattern, "part", s)
		goto end
	}
	part.wildcard = strings.HasSuffix(s, "*")
	part.prefix = strings.TrimSuffix(s, "*")
	if strings.ContainsAny(part.prefix, "*/?[] \t\r\n") {
		err = NewErr(ErrInvalidRepoPattern, "part", s)
		goto end
	}

end:
	return part, err
}

// String returns the pattern in its normalized (lower-case) form.
func (p RepoPattern) String() string {
	return p.text
}

// Matches reports whether repo, written owner/repo, matches the pattern.
func (p RepoPattern) Matches(repo string) (matches bool) {
	var owner, name string
	var found bool

	owner, name, found = strings.Cut(strings.ToLower(repo), "/")
	if !found {
		goto end
	}
	matches = p.owner.matches(owner) && p.repo.matches(name)

end:
	return matches
}

// Overlaps reports whether some repo matches both patterns.
func (p RepoPattern) Overlaps(other RepoPattern) bool {
	return p.owner.overlaps(other.owner) && p.repo.overlaps(other.repo)
}

// Compare ranks two patterns by specificity: it returns a positive number when
// p is more specific than other, a negative number when it is less, and zero
// when they rank the same. The owner part is compared first, then the repo
// part. Within a part, a literal beats any prefix, and a longer prefix beats a
// shorter one. Two overlapping patterns rank the same only when they are
// identical.
func (p RepoPattern) Compare(other RepoPattern) (result int) {
	result = p.owner.compare(other.owner)
	if result != 0 {
		goto end
	}
	result = p.repo.compare(other.repo)

end:
	return result
}

func (pp patternPart) matches(s string) (matches bool) {
	if pp.wildcard {
		matches = strings.HasPrefix(s, pp.prefix)
		goto end
	}
	matches = s == pp.prefix

end:
	return matches
}

func (pp patternPart) overlaps(other patternPart) (overlaps bool) {
	switch {
	case !pp.wildcard && !other.wildcard:
		overlaps = pp.prefix == other.prefix
	case !pp.wildcard:
		overlaps = strings.HasPrefix(pp.prefix, other.prefix)
	case !other.wildcard:
		overlaps = strings.HasPrefix(other.prefix, pp.prefix)
	default:
		overlaps = strings.HasPrefix(pp.prefix, other.prefix) || strings.HasPrefix(other.prefix, pp.prefix)
	}
	return overlaps
}

func (pp patternPart) compare(other patternPart) (result int) {
	switch {
	case !pp.wildcard && !other.wildcard:
		result = 0
	case !pp.wildcard:
		result = 1
	case !other.wildcard:
		result = -1
	default:
		result = len(pp.prefix) - len(other.prefix)
	}
	return result
}

// validateRepo checks that repo is written owner/repo with both parts
// non-empty and free of wildcards and whitespace.
func validateRepo(repo string) (err error) {
	var owner, name string
	var found bool

	owner, name, found = strings.Cut(repo, "/")
	if !found || owner == "" || name == "" {
		err = NewErr(ErrInvalidRepo, "repo", repo)
		goto end
	}
	if strings.ContainsAny(owner, "*?[] \t\r\n") || strings.ContainsAny(name, "/*?[] \t\r\n") {
		err = NewErr(ErrInvalidRepo, "repo", repo)
		goto end
	}

end:
	return err
}
