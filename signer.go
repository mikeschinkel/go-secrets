package secrets

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Algorithm names a signature algorithm a Signer can be asked for.
type Algorithm string

// RS256 is RSASSA-PKCS1-v1_5 with SHA-256, as JWS names it.
const RS256 Algorithm = "RS256"

// Signer signs data with a master key. A Minter uses it to sign whatever its
// provider needs (for a GitHub App, the JWT). The key itself is never exposed:
// an ssh-agent key never leaves the agent, and a PEM key stays in the
// broker's memory.
type Signer interface {
	// PublicKey returns the signing key's public half.
	PublicKey() crypto.PublicKey
	// Sign signs data, which the signer hashes itself, with alg.
	Sign(ctx context.Context, alg Algorithm, data []byte) ([]byte, error)
}

// agentSigner signs through an ssh-agent connection.
type agentSigner struct {
	conn   net.Conn
	client agent.ExtendedAgent
	key    *agent.Key
}

var _ Signer = (*agentSigner)(nil)

func (s *agentSigner) PublicKey() (pub crypto.PublicKey) {
	var parsed ssh.PublicKey
	var cpk ssh.CryptoPublicKey
	var ok bool
	var err error

	parsed, err = ssh.ParsePublicKey(s.key.Blob)
	if err != nil {
		goto end
	}
	cpk, ok = parsed.(ssh.CryptoPublicKey)
	if !ok {
		goto end
	}
	pub = cpk.CryptoPublicKey()

end:
	return pub
}

// Sign always asks the agent for rsa-sha2-256. Without that flag an RSA key
// signs ssh-rsa, which is SHA-1.
func (s *agentSigner) Sign(ctx context.Context, alg Algorithm, data []byte) (sig []byte, err error) {
	var signature *ssh.Signature
	var stop func() bool

	if alg != RS256 {
		err = NewErr(ErrUnsupportedAlgorithm, "algorithm", string(alg))
		goto end
	}
	if s.key.Type() != ssh.KeyAlgoRSA {
		err = NewErr(ErrKeyNotRSA, "key_type", s.key.Type())
		goto end
	}
	// The agent protocol takes no context, so a cancelled context unblocks a
	// pending signature (one waiting on a touch, say) by expiring the socket.
	stop = context.AfterFunc(ctx, func() {
		s.expireConn()
	})
	signature, err = s.client.SignWithFlags(s.key, data, agent.SignatureFlagRsaSha256)
	stop()
	if err != nil {
		err = signingErr(ctx, err)
		goto end
	}
	if signature.Format != ssh.KeyAlgoRSASHA256 {
		err = NewErr(ErrUnexpectedSignature, "format", signature.Format)
		goto end
	}
	sig = signature.Blob

end:
	if err != nil {
		err = WithErr(err, ErrSource, "fingerprint", ssh.FingerprintSHA256(s.key))
	}
	return sig, err
}

// signingErr wraps an agent signing failure, adding the context's error when
// cancellation is what stopped it.
func signingErr(ctx context.Context, cause error) (err error) {
	err = NewErr(ErrSigning, cause)
	if ctx.Err() != nil {
		err = WithErr(err, ctx.Err())
	}
	return err
}

func (s *agentSigner) expireConn() {
	err := s.conn.SetDeadline(time.Unix(1, 0))
	if err != nil {
		// The connection is already closed, so the pending signature fails anyway.
		return
	}
}

// close closes the agent connection.
func (s *agentSigner) close() (err error) {
	err = s.conn.Close()
	if err != nil {
		err = NewErr(ErrClosingAgent, err)
	}
	return err
}

// keySigner signs in process with a private key parsed from a PEM block.
type keySigner struct {
	key crypto.Signer
}

var _ Signer = (*keySigner)(nil)

func (s *keySigner) PublicKey() crypto.PublicKey {
	return s.key.Public()
}

func (s *keySigner) Sign(_ context.Context, alg Algorithm, data []byte) (sig []byte, err error) {
	var rsaKey *rsa.PrivateKey
	var ok bool
	var sum [sha256.Size]byte

	if alg != RS256 {
		err = NewErr(ErrUnsupportedAlgorithm, "algorithm", string(alg))
		goto end
	}
	rsaKey, ok = s.key.(*rsa.PrivateKey)
	if !ok {
		err = NewErr(ErrKeyNotRSA)
		goto end
	}
	sum = sha256.Sum256(data)
	sig, err = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		err = NewErr(ErrSigning, err)
		goto end
	}

end:
	return sig, err
}

// newKeySigner parses a PEM private key. An encrypted key, or one of a type
// that cannot sign, is refused. The parse error is dropped from the returned
// error so that nothing derived from the key material reaches an error.
func newKeySigner(pemBytes []byte) (s *keySigner, err error) {
	var raw any
	var signer crypto.Signer

	raw, err = ssh.ParseRawPrivateKey(pemBytes)
	if err != nil {
		err = NewErr(ErrUnsupportedKey)
		goto end
	}
	signer, err = asCryptoSigner(raw)
	if err != nil {
		goto end
	}
	s = &keySigner{key: signer}

end:
	return s, err
}

func asCryptoSigner(raw any) (signer crypto.Signer, err error) {
	switch key := raw.(type) {
	case *ed25519.PrivateKey:
		signer = *key
	case crypto.Signer:
		signer = key
	default:
		err = NewErr(ErrUnsupportedKey)
	}
	return signer, err
}
