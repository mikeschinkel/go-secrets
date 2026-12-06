## Approach

Change `Minter.Revoke` to take a request struct, matching `Mint`:

    Revoke(ctx context.Context, req RevokeRequest) error

    type RevokeRequest struct {
        Credential *Credential  // the credential to revoke, one this minter minted
        HTTPClient *http.Client // the broker's client; never nil
    }

`RevokeRequest` sits in `minter.go` beside `MintRequest`. The `Revoke` doc comment says the minter sends its revoke through `req.HTTPClient`; when it authorizes as the credential itself, it builds `&http.Client{Transport: req.Credential.Transport(req.HTTPClient.Transport)}` with the client's other fields kept.

### Broker side

- `revokeAll` in `lease.go` takes the broker's `*http.Client` and builds a `RevokeRequest` for each minted credential.
- `Lease` holds that client alongside its minter; `newLease` takes it, and `Broker.Mint` passes `b.httpClient`.
- `mintWith` in `mint.go` passes `b.httpClient` to `revokeAll` for partial-mint and mismatch cleanup.
- `applyDefaults` already sets `http.DefaultClient` when `BrokerArgs.HTTPClient` is nil, so every revoke gets a non-nil client.

### Docs

- `BrokerArgs.HTTPClient`'s comment says minters use it to mint and to revoke.
- README "Leases and revocation" says revokes go through `BrokerArgs.HTTPClient`.

### Tests (`test/` module)

- `fakeMinter.Revoke` takes a `RevokeRequest` and sends its DELETE through `req.Credential.Transport(req.HTTPClient.Transport)`, wrapped in a client that keeps `req.HTTPClient`'s other fields.
- A TLS fake API (`httptest.NewTLSServer`) is reachable only through its own `server.Client()`, which is passed as `BrokerArgs.HTTPClient`; `http.DefaultTransport` fails its certificate check. Two tests use it: one revokes through `Lease.Release`, one through partial-mint cleanup. Both assert the revoke reached the server. Existing tests stay on plain HTTP.
- `just test` and `just lint` pass with `GOWORK=off`.
