#!/usr/bin/env bash
# Prints the commit after which CI should start scanning, or nothing to scan the
# whole history.
#
#   HEAD_SHA        newest commit to scan
#   BASE_SHA        pull request base, or the branch tip before a push; may be
#                   empty, all zeros (new branch) or gone (force push)
#   SCAN_BRANCH     branch being scanned
#   DEFAULT_BRANCH  other branches fall back to where they forked from this one
set -euo pipefail

candidates=("${BASE_SHA:-}")
if [[ "${SCAN_BRANCH}" != "${DEFAULT_BRANCH}" ]]; then
  candidates+=("origin/${DEFAULT_BRANCH}")
fi

for candidate in "${candidates[@]}"; do
  if [[ -n "${candidate}" ]] && git cat-file -e "${candidate}^{commit}" 2>/dev/null; then
    git merge-base "${candidate}" "${HEAD_SHA}" && exit 0
  fi
done
exit 0
