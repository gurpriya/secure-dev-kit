#!/usr/bin/env bash
# Runs every test suite; exits non-zero if any fails.
set -u
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." || exit 2
rc=0
python3 -B -m unittest discover -s tests || rc=1
if command -v node >/dev/null 2>&1; then node --test tests/test_dashboard.js || rc=1; else echo "skip: node not installed"; fi
bash tests/test_recon.sh || rc=1
python3 -B scripts/aggregate_findings.py --validate-only examples/sample-findings || rc=1
exit $rc
