# Tripwire

Tripwire keeps secrets out of Git and cleans up when one gets through. It scans
commits locally and in CI, alerts your team when a secret leaks, and replaces
leaked AWS keys automatically.

```mermaid
flowchart LR
  commit[git commit] --> hook{Pre-commit scan}
  hook -->|secret| blocked[Commit blocked]
  hook -->|clean| push[git push]
  push --> ci{CI scan}
  ci -->|clean| ok[Checks pass]
  ci -->|secret| fail[Checks fail]
  fail --> chat[Discord / Slack]
  fail --> server[Tripwire server]
  server --> alerts[Discord / Slack / webhook]
  server --> rotate[Rotate AWS key]
  rotate --> vault[(Vault)]
  cron[Weekly CronJob] --> rotate
```

| Part | What it does |
|---|---|
| Pre-commit hooks | Gitleaks and TruffleHog block a commit that contains a secret. |
| `secrets-scan` workflow | Scans the new commits of every push and pull request, then fails the check and alerts if a secret is found. |
| Tripwire server | Receives each Gitleaks finding, alerts every configured channel, then rotates the credential if a provider supports it. |
| Scheduled rotation | Replaces AWS keys older than 90 days, even without a leak. |

**Supported today:** AWS IAM access keys, stored in HashiCorp Vault. All other
leaks are alerted but must be revoked by hand. A GitHub token provider is planned.

## Quick start

### Block secrets locally

You need [pre-commit](https://pre-commit.com/),
[Gitleaks](https://github.com/gitleaks/gitleaks) and
[TruffleHog](https://github.com/trufflesecurity/trufflehog).

```bash
pre-commit install
```

Check that it works by trying to commit a random fake key:

```bash
echo "AWS_ACCESS_KEY_ID=AKIA$(LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 16)" > test.txt
git add test.txt && git commit -m "test"   # expected: blocked by Gitleaks
git restore --staged test.txt && rm test.txt
```

The key has to look random. Gitleaks deliberately ignores documented example keys
and repetitive filler, and the TruffleHog hook reports only credentials that
really work, so neither reacts to an obvious fake.

### Run the server

You need [Go](https://go.dev/) 1.25 or later.

```bash
export TRIPWIRE_WEBHOOK_TOKEN='<choose-a-long-random-token>'
go run .
```

Send it a test event:

```bash
curl -X POST http://localhost:8080/webhook/detection \
  -H "Authorization: Bearer $TRIPWIRE_WEBHOOK_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "repository": "myorg/myapp",
    "branch": "main",
    "commit_sha": "abc1234",
    "rule": "aws-access-token",
    "file_path": "config/settings.py",
    "author": "dev@example.com",
    "access_key_id": "<leaked-key-id>"
  }'
```

Without further configuration this only simulates a rotation.

### Connect CI

Add these GitHub Actions secrets. Each is optional, and anything unset is skipped.

| Secret | Purpose |
|---|---|
| `DISCORD_WEBHOOK_URL` | Alert Discord directly from CI |
| `SLACK_WEBHOOK_URL` | Alert Slack directly from CI |
| `TRIPWIRE_EVENT_WEBHOOK_URL` | Your server: `https://<host>/webhook/detection` |
| `TRIPWIRE_WEBHOOK_TOKEN` | Same token the server uses |

To block merging, mark the **Gitleaks** and **TruffleHog** checks as required in
the branch protection settings. GitHub does not pass secrets to pull requests from
forks, so those are scanned but do not alert.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `TRIPWIRE_WEBHOOK_TOKEN` | required | Bearer token for `/webhook/detection` |
| `LISTEN_ADDR` | `:8080` | Address the server listens on |
| `DISCORD_WEBHOOK_URL` | | Discord alerts |
| `SLACK_WEBHOOK_URL` | | Slack alerts |
| `ALERT_WEBHOOK_URL` | | Alerts as plain JSON to any endpoint |
| `ROTATION_ENABLED` | `true` | Set to `false` to turn scheduled rotation off. Does not affect leaks. |

AWS rotation is off until `AWS_ROTATION_IAM_USER` is set, and then also needs Vault:

| Variable | Default | Purpose |
|---|---|---|
| `AWS_ROTATION_IAM_USER` | | IAM user whose keys Tripwire manages |
| `AWS_ROTATION_MAX_KEY_AGE` | `2160h` (90 days) | Age at which a scheduled run replaces the key |
| `AWS_ROTATION_GRACE_PERIOD` | `24h` | How long a replaced key is left alone before scheduled runs retire it |
| `AWS_ROTATION_RULE_PREFIXES` | `aws-` | Comma-separated rule prefixes that count as an AWS leak |
| `AWS_REGION` and other AWS SDK variables | | Tripwire's own AWS credentials, from any source the SDK supports |
| `VAULT_ADDR` | | Vault address |
| `VAULT_ROLE_ID`, `VAULT_SECRET_ID` | | AppRole login (preferred) |
| `VAULT_TOKEN` | | Token login, used when AppRole is not set |
| `VAULT_KV_MOUNT` | `secret` | KV v2 mount |

## AWS key rotation

Tripwire stores the key your applications should use at
`secret/tripwire/aws/<iam-user>`, in the fields `access_key_id` and
`secret_access_key`. Applications must read it from there, and read it again when
it changes.

**When a key leaks**, Tripwire creates a new key, stores it in Vault, and then
deactivates the leaked one. It ignores keys that do not belong to the configured
user. If a step before deactivation fails, **the leaked key stays active** and the
server answers with an error, so that a Vault outage does not become an
application outage.

**On the weekly run**, Tripwire replaces the current key if it is too old. The old
key keeps working until the next run after the grace period, which deactivates it.
The run after that deletes it.

Before you turn it on:

- **Move applications to Vault first.** One still using an old key stops working
  when that key is deactivated.
- **Leave a key slot free.** IAM allows two keys per user. Tripwire will not remove
  an active key unless it knows a replacement exists, and reports an error instead.
- **Run Tripwire as a different identity** than the user it rotates, or it will
  disable its own credentials. It needs `iam:ListAccessKeys`,
  `iam:CreateAccessKey`, `iam:UpdateAccessKey` and `iam:DeleteAccessKey` on that
  user.
- **Set up Vault** with the [Terraform module](terraform/README.md), and give
  Tripwire a SecretID that does not expire unnoticed.

To undo a deactivation, run
`aws iam update-access-key --user-name <user> --access-key-id <id> --status Active`.

## Deploy to Minikube

1. Build the image inside Minikube:

   ```bash
   minikube start
   eval $(minikube docker-env)
   docker build -t tripwire:latest .
   ```

2. Put the values listed in [`k8s/secret.yaml`](k8s/secret.yaml) into `.env`, which
   Git ignores, and create the secret:

   ```bash
   kubectl create secret generic tripwire-secrets --from-env-file=.env
   ```

3. Deploy the server. Add the CronJob if you want scheduled rotation:

   ```bash
   kubectl apply -f k8s/configmap.yaml -f k8s/deployment.yaml -f k8s/service.yaml
   kubectl apply -f rotation/cron.yaml
   ```

4. Check it:

   ```bash
   kubectl get pods -l app=tripwire
   kubectl port-forward svc/tripwire 8080:8080
   curl http://localhost:8080/healthz
   ```

Run a single replica: the server remembers handled events in memory for 24 hours,
and a second replica would alert twice.

## When a secret leaks

1. **Revoke it first.** Once pushed, treat it as compromised, even in a private
   repository. For the managed AWS user, check that the Tripwire log says `rotated`
   or `revoked`.
2. Put the replacement in Vault or another secret store, not in the code.
3. Remove the secret from history with
   [`git filter-repo`](https://github.com/newren/git-filter-repo) and force-push.
   This does not replace step 1.

## Development

```bash
go test ./...                             # Go tests
./scripts/run-secret-scan-testcases.sh    # every custom Gitleaks rule
```

| Path | Contents |
|---|---|
| `main.go` | `serve` (default) and `rotate` commands |
| `internal/server/` | Detection webhook, alert fan-out, duplicate detection |
| `internal/vault/` | Vault client |
| `alerting/` | Discord, Slack and webhook messages |
| `rotation/` | Provider interface, AWS and simulated providers, CronJob manifest |
| `cmd/report-findings/` | Sends a Gitleaks report to the server, used by CI |
| `cmd/alerting/` | Sends a sample Discord alert |
| `scripts/` | CI scan scripts and the rule tests |
| `k8s/`, `terraform/`, `vault/` | Deployment and Vault setup |

[AGENTS.md](AGENTS.md) has the rules for changing this code. To test the pipeline
against a repository with planted secrets, use
[twt-repo](https://github.com/miravuong/twt-repo).

## License

[MIT](LICENSE). Built by Mirabel Vuong and Andrew Duong.
