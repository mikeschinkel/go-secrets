# Lessons Learned

A capture log of corrections, newest last. Entries are appended by
`endless lesson write`, which commits this file on the main checkout as it
writes — so recording a lesson never waits on a task landing, and never
dirties a worktree.

## Format

```
### [YYYY-MM-DD] One-line summary
<the lesson — what went wrong, why, and the rule that replaces it>
- **Project**: <project>
```

---

## Entries

### [2026-12-02] Don't restrict a package's dependencies beyond what Mike asked
Planning E-2730 (go-secrets credential broker), I wrote plan item P1 'requires only the standard library and golang.org/x/crypto' on my own initiative, then used it to skip go-dt path types that the house rules require. Mike called P1 an over-reach by the agent and had the task reopened to use go-dt. A dependency limit is a constraint only when Mike states it; keeping a package light is not a reason to drop house packages such as go-dt.
- **Project**: go-secrets

### [2026-12-03] Don't argue against a retry because some failures are permanent
Proposing an Endless task after E-2736's session bind was declined, I hedged a retry by noting some failures are permanent and won't be fixed by retrying. Mike said that concern is moot: a retry fixes the transient share and costs nothing on the permanent share, which fails as often with or without it. When a remedy helps some cases and hurts none, recommend it outright instead of listing cases where it doesn't help as a counterweight.
- **Project**: go-secrets
