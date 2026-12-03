package secrets

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"

	"github.com/mikeschinkel/go-dt"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// MaterialKind names what a source yielded.
type MaterialKind string

const (
	// MaterialSigner is a key held by ssh-agent; it never leaves the agent.
	MaterialSigner MaterialKind = "signer"
	// MaterialPrivateKey is a PEM private key, signing in process.
	MaterialPrivateKey MaterialKind = "private-key"
	// MaterialStaticToken is a token of unknown scope, treated as a full master.
	MaterialStaticToken MaterialKind = "static-token"
)

// material is what resolving a source produced. Exactly one of signer and
// token is set.
type material struct {
	kind        MaterialKind
	signer      Signer
	agent       *agentSigner
	token       string
	agentSocket dt.Filepath
	opPath      dt.Filepath
}

// close releases the agent connection, if any.
func (m *material) close() (err error) {
	if m.agent == nil {
		goto end
	}
	err = m.agent.close()
	m.agent = nil

end:
	return err
}

// resolveSource turns a parsed source into material. A failure is an error;
// nothing falls back to another source.
func (b *Broker) resolveSource(ctx context.Context, src Source) (m *material, err error) {
	var value []byte
	var found bool
	var envValue string

	m = &material{}
	switch src.kind {
	case SourceSSHAgent:
		err = b.resolveAgent(ctx, src, m)
		goto end
	case SourceFile:
		value, err = readSourceFile(src.path)
	case SourceEnv:
		envValue, found = os.LookupEnv(src.envName)
		if !found {
			err = NewErr(ErrEmptySecret, "variable", src.envName)
		}
		value = []byte(envValue)
	case SourceCmd:
		value, err = b.runHelper(ctx, src.program, src.args)
	case SourceOnePassword:
		m.opPath, err = b.findOp()
		if err != nil {
			goto end
		}
		value, err = b.runHelper(ctx, m.opPath, []string{"read", src.uri})
	default:
		err = NewErr(ErrUnknownSourceScheme)
	}
	if err != nil {
		goto end
	}
	err = m.fromValue(value)

end:
	if err != nil {
		m = nil
		err = WithErr(err, ErrSource, "source", src.uri)
	}
	return m, err
}

// fromValue sniffs a value: a PEM block is a private key, and any other
// non-empty value is a static token.
func (m *material) fromValue(value []byte) (err error) {
	trimmed := bytes.TrimSpace(value)
	if len(trimmed) == 0 {
		err = NewErr(ErrEmptySecret)
		goto end
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		m.kind = MaterialPrivateKey
		m.signer, err = newKeySigner(trimmed)
		goto end
	}
	if !validToken(trimmed) {
		err = NewErr(ErrInvalidToken)
		goto end
	}
	m.kind = MaterialStaticToken
	m.token = string(trimmed)

end:
	return err
}

// validToken accepts printable ASCII with no spaces, which is every token
// format a provider issues and keeps a value from injecting into a header.
func validToken(token []byte) (valid bool) {
	var c byte

	for _, c = range token {
		if c <= ' ' || c >= 0x7f {
			goto end
		}
	}
	valid = true

end:
	return valid
}

// readSourceFile reads a file source, refusing one that group or others can
// read (on systems with Unix permissions).
func readSourceFile(path dt.Filepath) (value []byte, err error) {
	var info os.FileInfo

	info, err = path.Stat()
	if err != nil {
		err = NewErr(ErrReadingSource, "path", path, err)
		goto end
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		err = NewErr(ErrFileTooOpen, "path", path, "mode", info.Mode().Perm().String())
		goto end
	}
	value, err = path.ReadFile()
	if err != nil {
		err = NewErr(ErrReadingSource, "path", path, err)
		goto end
	}

end:
	return value, err
}

// runHelper runs a program with no shell. Its stdout is the value; its stdin
// and stderr are the broker's, so a helper's prompt reaches the user. An
// error never includes stdout.
func (b *Broker) runHelper(ctx context.Context, program dt.Filepath, args []string) (value []byte, err error) {
	var cmd *exec.Cmd
	var stdout bytes.Buffer
	var exitErr *exec.ExitError

	cmd = exec.CommandContext(ctx, string(program), args...)
	cmd.Stdin = b.stdin
	cmd.Stdout = &stdout
	cmd.Stderr = b.stderr
	err = cmd.Run()
	if errors.As(err, &exitErr) {
		err = NewErr(ErrHelperFailed, "program", program, "exit_code", exitErr.ExitCode())
		goto end
	}
	if err != nil {
		err = NewErr(ErrHelperFailed, "program", program, err)
		goto end
	}
	value = stdout.Bytes()

end:
	return value, err
}

// findOp returns the op binary: BrokerArgs.OpPath, else op found on PATH.
func (b *Broker) findOp() (opPath dt.Filepath, err error) {
	if b.opPath != "" {
		opPath = b.opPath
		goto end
	}
	opPath, err = dt.Filepath("op").LookPath()
	if err != nil {
		err = NewErr(ErrHelperNotFound, "program", "op", err)
		goto end
	}

end:
	return opPath, err
}

// resolveAgent dials the agent, from the source's socket or SSH_AUTH_SOCK, and
// picks the key whose SHA256 fingerprint the source names. The fingerprint
// pins the key, so a different agent cannot substitute a key it does not hold.
func (b *Broker) resolveAgent(ctx context.Context, src Source, m *material) (err error) {
	var conn net.Conn
	var dialer net.Dialer
	var client agent.ExtendedAgent
	var key *agent.Key

	m.agentSocket = src.socket
	if m.agentSocket == "" {
		m.agentSocket = dt.Filepath(os.Getenv("SSH_AUTH_SOCK"))
	}
	if m.agentSocket == "" {
		err = NewErr(ErrAgentUnavailable, "variable", "SSH_AUTH_SOCK")
		goto end
	}
	conn, err = dialer.DialContext(ctx, "unix", string(m.agentSocket))
	if err != nil {
		err = NewErr(ErrAgentUnavailable, "socket", m.agentSocket, err)
		goto end
	}
	client = agent.NewClient(conn)
	key, err = findAgentKey(client, src.fingerprint)
	if err != nil {
		err = closeOnErr(conn, err)
		goto end
	}
	m.kind = MaterialSigner
	m.agent = &agentSigner{conn: conn, client: client, key: key}
	m.signer = m.agent

end:
	return err
}

func findAgentKey(client agent.ExtendedAgent, fingerprint string) (key *agent.Key, err error) {
	var keys []*agent.Key
	var candidate *agent.Key

	keys, err = client.List()
	if err != nil {
		err = NewErr(ErrAgentUnavailable, err)
		goto end
	}
	for _, candidate = range keys {
		if ssh.FingerprintSHA256(candidate) == fingerprint {
			key = candidate
			goto end
		}
	}
	err = NewErr(ErrKeyNotFound, "fingerprint", fingerprint)

end:
	return key, err
}

// closeOnErr closes c and joins any close failure to err.
func closeOnErr(c io.Closer, err error) error {
	closeErr := c.Close()
	if closeErr != nil {
		err = CombineErrs([]error{err, NewErr(ErrClosingAgent, closeErr)})
	}
	return err
}
