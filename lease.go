package secrets

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// Lease holds the credentials one Mint produced until the caller releases
// them. Release it on every exit path, including signal-driven cancellation:
//
//	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
//	defer stop()
//	lease, err := broker.Mint(ctx, args)
//	if err != nil { ... }
//	defer func() { err = errors.Join(err, lease.Release(ctx)) }()
type Lease struct {
	report  Report
	creds   []*Credential
	minter  Minter
	client  *http.Client
	timeout time.Duration

	mu       sync.Mutex
	released bool
}

func newLease(report Report, creds []*Credential, minter Minter, client *http.Client, timeout time.Duration) *Lease {
	return &Lease{report: report, creds: creds, minter: minter, client: client, timeout: timeout}
}

// Report says which source the lease used and how. Show its flags on every
// use.
func (l *Lease) Report() Report {
	return l.report
}

// Credential returns the credential minted for the named capability. It is
// refused after Release.
func (l *Lease) Credential(capability string) (cred *Credential, err error) {
	var c *Credential

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		err = NewErr(ErrCredentialReleased, "capability", capability)
		goto end
	}
	for _, c = range l.creds {
		if c.Capability() == capability {
			cred = c
			goto end
		}
	}
	err = NewErr(ErrUnknownCapability, "capability", capability)

end:
	return cred, err
}

// Release revokes every minted credential, through the broker's HTTP client,
// and marks every credential released, so none can be used again. It runs
// under a context that ignores
// the caller's cancellation, bounded by the broker's revoke timeout, so it
// still revokes after a signal has cancelled ctx. Every revoke failure is
// returned, joined. Release is idempotent: later calls return nil.
func (l *Lease) Release(ctx context.Context) (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		goto end
	}
	l.released = true
	err = revokeAll(ctx, l.minter, l.client, l.creds, l.timeout)

end:
	return err
}

// revokeAll revokes every minted credential through minter, handing it client,
// and marks every credential released, returning every failure joined.
func revokeAll(ctx context.Context, minter Minter, client *http.Client, creds []*Credential, timeout time.Duration) (err error) {
	var revokeCtx context.Context
	var cancel context.CancelFunc
	var cred *Credential
	var errs []error
	var revokeErr error

	revokeCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	for _, cred = range creds {
		if cred == nil {
			continue
		}
		if cred.Minted() {
			revokeErr = minter.Revoke(revokeCtx, RevokeRequest{Credential: cred, HTTPClient: client})
		}
		if revokeErr != nil {
			errs = append(errs, NewErr(ErrRevoke, "capability", cred.Capability(), "repo", cred.Repo(), revokeErr))
		}
		revokeErr = nil
		cred.markReleased()
	}
	err = CombineErrs(errs)
	return err
}
