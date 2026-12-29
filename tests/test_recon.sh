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
# A second folder with more routes than one folder may print, plus tests, gRPC, SOAP and a gateway file.
mkdir -p "$R/services/orders/tests" "$R/services/edge/config" "$R/services/rpc/protos" "$R/services/claims" "$R/.github/workflows"
i=1; while [ "$i" -le 30 ]; do echo "app.get(\"/orders/$i/test/x\", h)"; i=$((i+1)); done > "$R/services/orders/routes.js"
echo 'app.post("/only-in-a-test", h)' > "$R/services/orders/tests/a.js"
echo 'app.post("/only-in-a-test-file", h)' > "$R/services/orders/routes.test.js"
echo '{"routes":[{ "prefix": "/shop/", "upstream": "orders" }]}' > "$R/services/edge/config/routes.json"
printf 'service S {\n  rpc CancelOrder (A) returns (B);\n}\n' > "$R/services/rpc/protos/s.proto"
printf 'grpcio==1.0\n' > "$R/services/rpc/requirements.txt"
echo 'NS = "http://schemas.xmlsoap.org/soap/envelope/"' > "$R/services/claims/envelope.py"
printf 'on:\n  push:\n    paths: [x]\n' > "$R/.github/workflows/ci.yml"
printf '{\n  "session_secret": "zq8Xw2LmP4vRt9Ka",\n  "name": "demo"\n}\n' > "$R/config/defaults.json"
printf 'const apiKey = "zq8Xw2LmP4vRt9Kb";\n' > "$R/services/orders/tests/key.js"
mkdir -p "$R/.claude/skills/secure-code-auditor" "$R/.claude/worktrees/w" "$R/deploy" "$R/contracts" "$R/ext"
echo '{"hooks":{}}' > "$R/.claude/settings.json"
echo 'app.get("/own-skill")' > "$R/.claude/skills/secure-code-auditor/x.js"
echo 'app.get("/other-checkout")' > "$R/.claude/worktrees/w/x.js"
echo 'bind 0.0.0.0' > "$R/deploy/redis.conf"; echo 'services: {}' > "$R/deploy/compose.yaml"
mkdir -p "$R/desk"; echo '{"devDependencies":{"electron": "1"}}' > "$R/desk/package.json"
printf "auth.post('/login-x', h)\n" > "$R/deploy/auth.js"
printf 'server {\n  location /gate-x/ {\n  }\n}\n' > "$R/deploy/nginx.conf"
printf 'DB_PASSWORD=zq8Xw2LmP4\nOTHER_TOKEN=${FROM_ENV}\n' > "$R/deploy/local.env"
echo 'contract A {}' > "$R/contracts/A.sol"; echo '{"manifest_version": 3}' > "$R/ext/manifest.json"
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
  check "$out" 'services/orders: 30'
  check "$out" '/orders/25/'
  check "$out" '... 5 more, not shown'
  check "$out" '(2 lines in test files left out)'
  check "$out" 'rpc CancelOrder'
  check "$out" 'services/edge/config/routes.json:1:'
  check "$out" 'services/claims/envelope.py'
  check "$out" '  - grpc'
  check "$out" 'config/defaults.json: 1'
  check "$out" '.claude/settings.json'; check "$out" 'deploy/redis.conf'; check "$out" 'deploy/compose.yaml'
  check "$out" 'desk/package.json'; check "$out" '/login-x'; check "$out" 'location /gate-x/'
  check "$out" 'deploy/local.env: 1'; reject "$out" 'zq8Xw2LmP4'
  check "$out" 'NOT COVERED'; check "$out" 'contracts/A.sol'; check "$out" 'ext/manifest.json'
  reject "$out" '/own-skill'; reject "$out" '/other-checkout'; reject "$out" '.claude/skills/secure-code-auditor/x.js'
  reject "$out" 'zq8Xw2LmP4vRt9K'; reject "$out" 'tests/key.js: 1'
  reject "$out" '/orders/26/'; reject "$out" 'only-in-a-test'; reject "$out" 'ci.yml:3'
  reject "$out" 'LARGE REPOSITORY'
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
# A repository above the size limit says so.
mkdir -p "$T/big"; i=1; while [ "$i" -le 201 ]; do echo 'x = 1' > "$T/big/f$i.py"; i=$((i+1)); done
bash "$RECON" "$T/big" > "$T/big.out" 2>&1
check "$T/big.out" 'Size: 201 code and config files, 201 lines'
check "$T/big.out" 'LARGE REPOSITORY'
[ ! -e "$T/EXECUTED" ] || { echo "FAIL: project code was executed"; fail=1; }
[ "$fail" = 0 ] && echo "recon tests: OK"
exit "$fail"
