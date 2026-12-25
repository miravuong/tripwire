#!/usr/bin/env bash
# Checks every custom rule in .gitleaks.toml against a value it must detect, and
# checks that harmless look-alikes are not reported.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_FILE="${REPO_ROOT}/.gitleaks.toml"
LEAKS_FOUND=2

if ! command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks is required. Install with: brew install gitleaks" >&2
  exit 1
fi

WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"' EXIT

repeat() { printf "%0.s$1" $(seq "$2"); }

# Build the samples in pieces so that this script does not itself look like a
# leak. The file name is the ID of the rule that must match.
mkdir "${WORKDIR}/positive" "${WORKDIR}/negative"
positive() { printf '%s\n' "$2" >"${WORKDIR}/positive/$1.txt"; }

positive vault-token "vault_token = \"hvs"".$(repeat A 28)\""
positive database-uri "database_url = \"post""gres://tripwire:Sup3rSecurePass@db.internal:5432/tripwire\""
positive hardcoded-password "pass""word = \"Sup3rSecurePass\""
positive slack-webhook-url "slack = \"https://hooks"".slack.com/services/T$(repeat 1 8)/B$(repeat 2 8)/x8Kq2LmZ7vRt4NpW9sYb3HdF\""
positive kubernetes-sa-token "k8s""_token = \"eyJ$(repeat x 60)\""
positive webhook-with-token "webhook = \"https://alerts.internal/hook?tok""en=q7Zp2LxV9mKc4TnB8sWd\""

cat >"${WORKDIR}/negative/lookalikes.txt" <<'SAMPLES'
commit_sha = "abc1234def5678"
service_url = "https://example.com/path?foo=bar"
note = "password reset flow docs"
password = "password"
postgres_hint = "postgres://user@db.example.com/no-password"
SAMPLES

# scan DIR REPORT: writes the report and prints nothing. Fails if gitleaks itself
# fails, which must not be mistaken for "leaks found" or "no leaks".
scan() {
  local status=0
  gitleaks dir "$1" --config "${CONFIG_FILE}" --report-path "$2" \
    --exit-code "${LEAKS_FOUND}" --no-banner --log-level error || status=$?
  if [[ "${status}" -ne 0 && "${status}" -ne "${LEAKS_FOUND}" ]]; then
    echo "gitleaks failed with status ${status}" >&2
    exit 1
  fi
}

failures=0
check() { # check DESCRIPTION CONDITION...
  local description="$1"
  shift
  if "$@"; then
    echo "ok    ${description}"
  else
    echo "FAIL  ${description}"
    failures=$((failures + 1))
  fi
}
reports() { grep -q "\"RuleID\": \"$2\"" "$1"; }
has_sample() { [[ -f "${WORKDIR}/positive/$1.txt" ]]; }
is_clean() { ! grep -q '"RuleID"' "$1"; }

while IFS= read -r rule; do
  if ! has_sample "${rule}"; then
    check "${rule} has a test case" false
    continue
  fi
  report="${WORKDIR}/${rule}.json"
  scan "${WORKDIR}/positive/${rule}.txt" "${report}"
  check "${rule} is detected" reports "${report}" "${rule}"
done < <(sed -n 's/^id = "\(.*\)".*/\1/p' "${CONFIG_FILE}")

scan "${WORKDIR}/negative" "${WORKDIR}/negative.json"
check "look-alikes are not reported" is_clean "${WORKDIR}/negative.json"

if [[ "${failures}" -ne 0 ]]; then
  echo "${failures} check(s) failed" >&2
  exit 1
fi
