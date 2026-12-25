#!/usr/bin/env bash
# Scans the commits after SCAN_BASE (all history if empty) up to HEAD_SHA.
# Writes gitleaks-report.json, which contains the secrets and must not leave the
# runner, and a redacted results.sarif. Succeeds whether or not leaks are found,
# setting the step output "leaks"; a non-zero exit means the scan itself failed.
set -euo pipefail

LEAKS_FOUND=2
range="${HEAD_SHA}"
if [[ -n "${SCAN_BASE:-}" ]]; then
  range="${SCAN_BASE}..${HEAD_SHA}"
fi

scan() { # scan FORMAT FILE EXTRA_FLAGS...
  local format="$1" file="$2" status=0
  shift 2
  gitleaks git . --config .gitleaks.toml --log-opts="${range}" --redact --no-banner \
    --report-format "${format}" --report-path "${file}" --exit-code "${LEAKS_FOUND}" "$@" || status=$?
  if [[ "${status}" -ne 0 && "${status}" -ne "${LEAKS_FOUND}" ]]; then
    echo "gitleaks failed with status ${status}" >&2
    exit 1
  fi
  return "${status}"
}

leaks=false
scan sarif results.sarif --verbose || leaks=true
# --redact=0 so that the report names the leaked AWS key IDs.
scan json gitleaks-report.json --redact=0 --log-level error || leaks=true

echo "leaks=${leaks}" | tee -a "${GITHUB_OUTPUT:-/dev/null}"
