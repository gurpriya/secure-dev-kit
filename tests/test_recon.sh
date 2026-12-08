#!/usr/bin/env bash
# Runs recon.sh on a throwaway fixture with both engines (ripgrep, if found, and
# the grep fallback) and checks the outputs. Usage: bash tests/test_recon.sh
# Set RECON_RG=/path/to/rg to test the ripgrep path when rg is not on PATH.
set -u
KIT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
RECON="$KIT/skills/secure-code-auditor/scripts/recon.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/recontest.XXXXXX")"; trap 'rm -rf "$T"' EXIT
R="$T/repo with spaces"
mkdir -p "$R/src/my routes" "$R/node_modules/x" "$R/config" "$R/infra" "$R/security-audit" "$R/.claude" "$R/.git/refs/heads"
echo '{"dependencies":{"express":"4"}}' > "$R/src/my routes/package.json"
echo 'invoiceRouter.get("/inv/:id", h)' > "$R/src/my routes/invoices.js"
echo 'app.post("/never")' > "$R/node_modules/x/index.js"
echo 'app.get("/self")' > "$R/security-audit/x.js"
echo 'resource "aws_s3_bucket" "b" {}' > "$R/infra/main.tf"
printf '  resources :invoices\n' > "$R/config/routes.rb"
echo 'ref: refs/heads/main' > "$R/.git/HEAD"; echo abc123 > "$R/.git/refs/heads/main"
printf '#!/bin/sh\ntouch "%s/EXECUTED"\n' "$T" > "$R/semgrep"; chmod +x "$R/semgrep"
fail=0
check() { if grep -qF -- "$2" "$1"; then :; else echo "FAIL [$1]: missing: $2"; fail=1; fi; }
reject() { if grep -qF -- "$2" "$1"; then echo "FAIL [$1]: unexpected: $2"; fail=1; fi; }
run() {  # $1 = label, rest = env
  local out="$T/$1.out"; shift
  env "$@" bash "$RECON" "$R" > "$out" 2>&1
  check "$out" "src/my routes/package.json"
  check "$out" '"express"'
  check "$out" 'invoiceRouter.get'
  check "$out" 'config/routes.rb:1:'
  check "$out" 'Branch: main'
  reject "$out" '/never'; reject "$out" '/self'; reject "$out" 'main.tf:1'
}
run grep PATH="/usr/bin:/bin" RECON_RG=
check "$T/grep.out" "Search engine: grep"
RG="${RECON_RG:-$(command -v rg || true)}"
if [ -n "$RG" ]; then
  run rg PATH="/usr/bin:/bin" RECON_RG="$RG"
  check "$T/rg.out" "Search engine: ripgrep"
  diff <(sed 1,5d "$T/rg.out") <(sed 1,5d "$T/grep.out") >/dev/null || { echo "FAIL: rg and grep outputs differ"; diff "$T/rg.out" "$T/grep.out"; fail=1; }
else
  echo "skip: ripgrep not found (set RECON_RG to test it)"
fi
[ ! -e "$T/EXECUTED" ] || { echo "FAIL: project code was executed"; fail=1; }
[ "$fail" = 0 ] && echo "recon tests: OK"
exit "$fail"
