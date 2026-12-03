package secrets

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mikeschinkel/go-dt"
)

// SourceKind names a source URI's scheme.
type SourceKind string

const (
	// SourceSSHAgent is ssh-agent://<SHA256 fingerprint>[?socket=<path>].
	SourceSSHAgent SourceKind = "ssh-agent"
	// SourceFile is file:///<absolute path>.
	SourceFile SourceKind = "file"
	// SourceEnv is env://<NAME>.
	SourceEnv SourceKind = "env"
	// SourceCmd is cmd:///<absolute program>?<arg>+<arg>.
	SourceCmd SourceKind = "cmd"
	// SourceOnePassword is op://…, passed unchanged to op read.
	SourceOnePassword SourceKind = "op"
	// SourceKeychain is keychain://…, refused until it is supported.
	SourceKeychain SourceKind = "keychain"
)

// refusedVariables are never read, even when an env:// source names one,
// because agent sessions and CI commonly carry them.
var refusedVariables = []string{"GH_TOKEN", "GITHUB_TOKEN"}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Source is a parsed source URI. It names where a master lives, never its
// value.
type Source struct {
	kind        SourceKind
	uri         string
	fingerprint string
	socket      dt.Filepath
	path        dt.Filepath
	envName     string
	program     dt.Filepath
	args        []string
}

// Kind returns the source's scheme.
func (s Source) Kind() SourceKind {
	return s.kind
}

// String returns the source URI as written.
func (s Source) String() string {
	return s.uri
}

// ParseSource parses a source URI. keychain:// is refused with
// ErrSourceNotSupported and any other unknown scheme with
// ErrUnknownSourceScheme.
func ParseSource(uri string) (s Source, err error) {
	var scheme, rest string
	var found bool

	scheme, rest, found = strings.Cut(uri, "://")
	if !found {
		err = NewErr(ErrInvalidSource)
		goto end
	}
	s.uri = uri
	s.kind = SourceKind(scheme)
	switch s.kind {
	case SourceSSHAgent:
		err = s.parseSSHAgent(rest)
	case SourceFile:
		err = s.parseFile(uri)
	case SourceEnv:
		err = s.parseEnv(rest)
	case SourceCmd:
		err = s.parseCmd(rest)
	case SourceOnePassword:
		if rest == "" {
			err = NewErr(ErrInvalidSource)
		}
	case SourceKeychain:
		err = NewErr(ErrSourceNotSupported)
	default:
		err = NewErr(ErrUnknownSourceScheme)
	}

end:
	if err != nil {
		err = WithErr(err, ErrSource, "source", uri)
	}
	return s, err
}

// parseSSHAgent reads everything up to "?" as the fingerprint, because a
// base64 fingerprint may hold "/" and "+".
func (s *Source) parseSSHAgent(rest string) (err error) {
	var query string
	var values url.Values
	var key string
	var socket string

	s.fingerprint, query, _ = strings.Cut(rest, "?")
	if !strings.HasPrefix(s.fingerprint, "SHA256:") || len(s.fingerprint) == len("SHA256:") {
		err = NewErr(ErrInvalidSource, "fingerprint", s.fingerprint)
		goto end
	}
	values, err = url.ParseQuery(query)
	if err != nil {
		err = NewErr(ErrInvalidSource, err)
		goto end
	}
	for key = range values {
		if key != "socket" {
			err = NewErr(ErrInvalidSource, "parameter", key)
			goto end
		}
	}
	socket = values.Get("socket")
	s.socket = dt.Filepath(socket)
	if s.socket != "" && !s.socket.IsAbs() {
		err = NewErr(ErrInvalidSource, ErrPathNotAbsolute, "socket", s.socket)
		goto end
	}

end:
	return err
}

func (s *Source) parseFile(uri string) (err error) {
	var u *url.URL

	u, err = url.Parse(uri)
	if err != nil {
		err = NewErr(ErrInvalidSource, err)
		goto end
	}
	if u.Host != "" || u.RawQuery != "" || u.Fragment != "" {
		err = NewErr(ErrInvalidSource, "path", u.Path)
		goto end
	}
	s.path = dt.Filepath(filepath.FromSlash(u.Path))
	if !s.path.IsAbs() {
		err = NewErr(ErrInvalidSource, ErrPathNotAbsolute, "path", s.path)
		goto end
	}

end:
	return err
}

func (s *Source) parseEnv(rest string) (err error) {
	var refused string

	if !envNameRE.MatchString(rest) {
		err = NewErr(ErrInvalidSource, "variable", rest)
		goto end
	}
	for _, refused = range refusedVariables {
		if strings.EqualFold(rest, refused) {
			err = NewErr(ErrRefusedVariable, "variable", rest)
			goto end
		}
	}
	s.envName = rest

end:
	return err
}

// parseCmd reads cmd:///<absolute program>?<arg>+<arg>. The program path and
// each argument are percent-decoded with url.PathUnescape, so "%20" is a space
// and "%2B" a literal plus.
func (s *Source) parseCmd(rest string) (err error) {
	var rawProgram, rawQuery, rawArg, arg, program string
	var hasQuery bool

	rawProgram, rawQuery, hasQuery = strings.Cut(rest, "?")
	program, err = url.PathUnescape(rawProgram)
	if err != nil {
		err = NewErr(ErrInvalidSource, err)
		goto end
	}
	s.program = dt.Filepath(program)
	if !s.program.IsAbs() {
		err = NewErr(ErrInvalidSource, ErrPathNotAbsolute, "program", s.program)
		goto end
	}
	if !hasQuery || rawQuery == "" {
		goto end
	}
	for _, rawArg = range strings.Split(rawQuery, "+") {
		arg, err = url.PathUnescape(rawArg)
		if err != nil {
			err = NewErr(ErrInvalidSource, err)
			goto end
		}
		s.args = append(s.args, arg)
	}

end:
	return err
}
