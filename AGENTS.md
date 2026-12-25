# AGENTS.md

Guidance for coding agents, and people, working on Tripwire. See
[README.md](README.md) for what it does and how to configure it.

## Commands

```bash
go test ./...                             # all Go tests; none need network access
go test ./rotation/providers/aws -run 'TestRotate/leak'
go vet ./... && gofmt -l .                # gofmt must print nothing
go mod tidy -diff                         # must print nothing
./scripts/run-secret-scan-testcases.sh    # needs gitleaks
actionlint && shellcheck scripts/*.sh     # after changing workflows or scripts
terraform -chdir=terraform fmt -check     # after changing terraform/
```

`.github/workflows/tests.yml` runs all of these except `actionlint`.

## How an event flows

1. `scripts/scan-base.sh` picks the commit range and `scripts/ci-gitleaks.sh` scans
   it.
2. `cmd/report-findings` turns each finding into a `rotation.DetectionEvent` and
   posts it to `/webhook/detection`.
3. `internal/server` authenticates it, drops duplicates, sends alerts, then calls
   `rotation.Service.RotateAll`.
4. Each provider decides whether the event concerns it, and returns `skipped` if
   not.

`tripwire rotate`, run by the CronJob, enters at `RotateAll` with
`Scheduled: true`.

## Rules that must hold

Breaking one of these leaks a secret or takes an application down.

**Secrets**

- Never log, return, or put in an error or event a secret value. An AWS access key
  ID is an identifier and may appear in events, but not in alerts or CI logs.
- Discord and Slack webhook URLs are credentials. Go's `*url.Error` includes the
  URL; see `redactURL`.
- `gitleaks-report.json` contains the leaked secrets. It must not be uploaded or
  printed. `results.sarif` is redacted.

**Rotation**

- Store the new credential before disabling the old one. If storing fails, delete
  the new one and leave the old one active.
- Deactivate, never delete, a key that was just in use. Deletion is irreversible
  and belongs to a later scheduled run.
- Act on a leak only when the event names a key of the configured user.
- When it is unclear whether a key is in use, return an error for a human.
- `DetectionEvent.Scheduled` must stay unsettable through JSON.

**Alerting**

- Alert before rotating, and never let one channel or a failed rotation suppress
  another alert.
- In CI, a scanner that crashes is not a leak: it fails the job without alerting.

## Conventions

- Tests must not contact AWS, Vault or chat services. Use the fakes in the existing
  tests. The AWS tests assert the exact order of operations; keep it that way.
- Prefer the standard library. The AWS SDK is the only direct dependency.
- Fail at startup on invalid configuration rather than guessing.
- Document new environment variables in the README tables.

**Gitleaks rules** (`.gitleaks.toml`): the first capture group is what gets checked
for entropy and redacted, so capture the secret itself and use `(?:...)` elsewhere.
Every rule needs a case in `scripts/run-secret-scan-testcases.sh`.

**Fake secrets in tests:** split them (`"AKIA" + "..."`) so that Tripwire's own scan
does not flag this repository. `planted.env` and `planted2.env` are deliberate
fakes.

**Gitleaks version:** `.pre-commit-config.yaml`, `secrets-scan.yml` and `tests.yml`
must agree.

## Adding a rotation provider

1. Implement `rotation.Provider` in `rotation/providers/<name>/`, following the
   rotation rules above. `Rotate` must be safe to call concurrently and to retry.
2. Enable it in `buildRotationProviders` in `main.go`, only when its configuration
   is present.
3. If it needs to know which credential leaked, add an identifier, never the secret,
   to `DetectionEvent`, and fill it in `cmd/report-findings`.

## Git

`CLAUDE.md` is a symlink to this file; edit `AGENTS.md`. Windows needs Developer
Mode and `git config core.symlinks true` to check it out as a link.
