# Release go-secrets v0.1.0

go-secrets has never been tagged. Its root module is released as v0.1.0 through its generated Release workflow (`.github/workflows/release.yml`), at `origin/main` as it stands once E-2814 (the broker's HTTP client passed to `Minter.Revoke`) has landed and been pushed, so go-ghutil's GitHub App minter (E-2734) can require go-secrets by a tag.

Before dispatching the workflow, `endless-go gomod release-check . --version v0.1.0` passes in the go-secrets checkout. The tag comes from the workflow, never by hand. The test module is not tagged, and no go-secrets code changes in this task; if the workflow or gate needs a fix, that fix is the only change, and it is reported as a grown item.
