#!/usr/bin/env bash
# Read-only reconnaissance for a security audit.
# Usage: recon.sh [repo_dir]   (default: current directory)
# Prints languages, frameworks, manifests, IaC/CI files, entry-point candidates,
# and which security tools are installed. Never executes project code: it only
# lists and greps files, and reads git metadata from .git/ directly.
# Works with ripgrep (rg) or plain find/grep (GNU or BSD/macOS). The file list
# is built once and reused by every section.
set -u
ROOT="${1:-.}"
cd -- "$ROOT" 2>/dev/null || { echo "cannot cd to $ROOT" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }
hr() { printf '\n== %s ==\n' "$1"; }
# Strip terminal control characters from untrusted names/lines (keep tab, newline).
clean() { LC_ALL=C tr -d '\001-\010\013-\037\177'; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/recon.XXXXXX")" || { echo "mktemp failed" >&2; exit 1; }
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
LIST0="$TMP/files0"   # NUL-separated (safe for xargs -0)
LIST="$TMP/files"     # newline-separated (for name matching / display)

# ---- pick the search engine ----------------------------------------------
# `command -v rg` only sees executables on PATH, not shell functions/aliases from
# an interactive shell. Set RECON_RG=/path/to/rg to force a specific binary.
RG="${RECON_RG:-}"
if [ -z "$RG" ] && have rg; then RG="$(command -v rg)"; fi
if [ -n "$RG" ] && [ ! -x "$RG" ]; then echo "warning: RECON_RG=$RG is not executable; using grep" >&2; RG=""; fi

# ---- build the file list once -------------------------------------------
# Skipped everywhere: VCS/dependency/build dirs, and this skill's own output
# (security-audit/, .security-tool-output/) and installed skills (.claude/) so
# re-runs don't report themselves.
if [ -n "$RG" ]; then
  MODE="ripgrep"
  # --no-ignore: gitignored files (.env, local keys) matter for a security review.
  "$RG" --files --hidden --no-ignore --null -g '!.git' -g '!node_modules' -g '!vendor' -g '!dist' -g '!build' \
     -g '!security-audit' -g '!.security-tool-output' -g '!.claude' -g '!*.min.js' 2>/dev/null > "$LIST0"
else
  MODE="grep"
  find . \( -name .git -o -name node_modules -o -name vendor -o -name dist -o -name build \
            -o -name security-audit -o -name .security-tool-output -o -name .claude \) -prune \
       -o -type f ! -name '*.min.js' -print0 2>/dev/null > "$LIST0"
fi
# Drop a leading "./" so both modes print the same paths.
LC_ALL=C tr '\0' '\n' < "$LIST0" | sed 's|^\./||' | LC_ALL=C sort > "$LIST"
# Rebuild the NUL list from the cleaned names (names containing newlines are dropped,
# they cannot round-trip through the newline list anyway).
LC_ALL=C tr '\n' '\0' < "$LIST" > "$LIST0"

FILES() { cat "$LIST"; }
# Like SEARCH, but over an explicit NUL-separated file list ($1).
SEARCH_IN() {
  local list="$1"; shift
  [ -s "$list" ] || return 0
  if [ "$MODE" = "ripgrep" ]; then
    xargs -0 "$RG" -n --no-heading --sort path -S -H "$@" -- < "$list" 2>/dev/null
  else
    # grep has no smart-case: callers pass -i wherever the rg pattern is all-lowercase.
    xargs -0 grep -nEIH "$@" -- < "$list" 2>/dev/null
  fi
}
# Paths of files matching an ERE (case-sensitive unless -i is passed first).
match_files() { grep -E "$@" "$LIST"; }
# Search contents of the cached file list. Args are grep/rg options + patterns.
SEARCH() { SEARCH_IN "$LIST0" "$@"; }

hr "Repository"
echo "Path: $(pwd)" | clean
echo "Search engine: $MODE ($(wc -l < "$LIST" | tr -d ' ') files)"
# Read HEAD without running git (a hostile .git/config could otherwise run code,
# e.g. via core.fsmonitor).
GITDIR=""
if [ -d .git ]; then
  GITDIR=".git"
elif [ -f .git ]; then
  GITDIR="$(sed -n 's/^gitdir: //p' .git | head -1)"
fi
if [ -n "$GITDIR" ] && [ -f "$GITDIR/HEAD" ]; then
  head_ref="$(head -1 "$GITDIR/HEAD")"
  case "$head_ref" in
    "ref: "*)
      ref="${head_ref#ref: }"; branch="${ref#refs/heads/}"; commit=""
      if [ -f "$GITDIR/$ref" ]; then commit="$(head -1 "$GITDIR/$ref")"
      elif [ -f "$GITDIR/packed-refs" ]; then commit="$(grep -F " $ref" "$GITDIR/packed-refs" | awk -v r="$ref" '$2==r{print $1; exit}')"
      fi ;;
    *) branch="(detached)"; commit="$head_ref" ;;
  esac
  printf 'Commit: %s  Branch: %s\n' "${commit:-unknown}" "$branch" | clean
else
  echo 'Commit: none (not a git repository: write app.commit "uncommitted" in findings.json and leave app.branch out)'
fi

hr "Languages (file counts by extension, top 15)"
sed -n 's/.*\.\([A-Za-z0-9]\{1,6\}\)$/\1/p' "$LIST" | sort | uniq -c | sort -rn | head -15

MANIFEST_RE='(^|/)(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|requirements[^/]*\.txt|Pipfile(\.lock)?|pyproject\.toml|poetry\.lock|uv\.lock|pom\.xml|build\.gradle(\.kts)?|gradle\.lockfile|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|[^/]*\.csproj|packages\.lock\.json|composer\.(json|lock)|Gemfile(\.lock)?|mix\.exs|pubspec\.yaml)$'
match_files "$MANIFEST_RE" > "$TMP/manifests"

hr "Manifests and lockfiles"
head -50 "$TMP/manifests" | clean

hr "Frameworks (heuristic)"
# Only dependency manifests (not lockfiles: too noisy and large).
grep -E '(^|/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|Pipfile|pom\.xml|build\.gradle(\.kts)?|go\.mod|composer\.json|Gemfile|Cargo\.toml|[^/]*\.csproj|mix\.exs|pubspec\.yaml)$' \
  "$TMP/manifests" | LC_ALL=C tr '\n' '\0' > "$TMP/deps0"
fw_found=0
if [ -s "$TMP/deps0" ]; then
  for pat in '"express"' '"@nestjs/core"' '"next"' '"react"' '"@angular/core"' '"vue"' '"svelte"' '"fastify"' '"koa"' \
             'django' 'flask' 'fastapi' 'spring-boot' 'ktor' 'Microsoft.AspNetCore' 'gin-gonic' 'labstack/echo' 'gofiber' 'go-chi/chi' 'gorilla/mux' 'graphql' 'twig/twig' 'phpmailer' \
             'laravel/framework' 'symfony/' 'rails' 'actix-web' 'axum' 'openai' 'anthropic' 'langchain' 'llama' 'transformers'; do
    if xargs -0 grep -l -i -F -- "$pat" < "$TMP/deps0" >/dev/null 2>&1; then
      echo "  - $pat"; fw_found=1
    fi
  done
else
  echo "  (no dependency manifests found)"
fi
if [ "$fw_found" = 0 ]; then
  echo "  (no known framework: if this app serves HTTP, its router is hand-written, e.g. node:http,"
  echo "   http.server or net/http with its own dispatch. Build the route list from the router's"
  echo "   registration calls; see the entry-point candidates below and the methodology file, Recon.)"
fi

hr "Infrastructure-as-code and containers"
match_files '(Dockerfile|Containerfile|docker-compose[^/]*\.ya?ml|\.tf$|\.tfvars$|\.bicep$|template\.ya?ml$|cloudformation|serverless\.ya?ml|Chart\.yaml|values\.ya?ml|kustomization\.ya?ml|Pulumi\.ya?ml)' | head -40 | clean
echo "Kubernetes manifests:"
match_files '\.ya?ml$' | LC_ALL=C tr '\n' '\0' > "$TMP/yaml0"
if [ -s "$TMP/yaml0" ]; then
  if [ "$MODE" = "ripgrep" ]; then
    xargs -0 "$RG" -l -- '^kind:[[:space:]]*(Deployment|Pod|StatefulSet|DaemonSet|Role|ClusterRole|Ingress|NetworkPolicy)' < "$TMP/yaml0" 2>/dev/null
  else
    xargs -0 grep -lE -- '^kind:[[:space:]]*(Deployment|Pod|StatefulSet|DaemonSet|Role|ClusterRole|Ingress|NetworkPolicy)' < "$TMP/yaml0" 2>/dev/null
  fi | head -20 | clean
fi

hr "CI/CD"
match_files '(^|/)(\.github/workflows/.*\.ya?ml|\.gitlab-ci\.yml|Jenkinsfile|azure-pipelines\.yml|\.circleci/config\.yml|bitbucket-pipelines\.yml|\.buildkite/)' | head -30 | clean

hr "Mobile apps"
match_files '(^|/)(AndroidManifest\.xml|Info\.plist|[^/]*\.entitlements|pubspec\.yaml|app\.json|app\.config\.(js|ts)|Podfile|network_security_config\.xml)$' | head -20 | clean

hr "Possible secret files (names only, contents NOT shown)"
match_files -i '(^|/)(\.env(\..*)?|[^/]*\.pem|[^/]*\.key|id_rsa|id_ed25519|[^/]*\.p12|[^/]*\.pfx|credentials(\.json)?|secrets?\.(ya?ml|json)|service-account[^/]*\.json|\.npmrc|\.pypirc|\.netrc)$' \
  | grep -v -E '\.example|\.sample|\.template' | head -30 | clean

hr "Entry-point candidates (routes/handlers; first 60)"
# Patterns contain capitals, so rg's smart-case is case-sensitive; grep matches that.
# [[:alnum:]_]* catches sub-routers such as invoiceRouter.get( / adminApp.use(.
{
SEARCH -e '[[:alnum:]_]*([Rr]outer|[Aa]pp|[Ss]erver)\.(get|post|put|patch|delete|all|use|route)\(' \
       -e '@(Get|Post|Put|Patch|Delete|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|Controller|RestController)([^A-Za-z]|$)' \
       -e '@(app|router|bp|blueprint)\.(route|get|post|put|patch|delete)\(' \
       -e '(^|[^A-Za-z_.])path\(|re_path\(|urlpatterns' \
       -e 'Route::(get|post|put|patch|delete|resource)' \
       -e 'Map(Get|Post|Put|Delete)\(|\[Http(Get|Post|Put|Delete)\]' \
       -e 'HandleFunc\(|\.Handle\(|[[:alnum:]_]*\.(GET|POST|PUT|PATCH|DELETE)\(|(^|[^A-Za-z_])(r|router|mux|api|g|e)\.(Get|Post|Put|Patch|Delete|Route|Group|Mount)\("' \
       -e 'export (async )?function (GET|POST|PUT|PATCH|DELETE)([^A-Za-z]|$)' \
       -e '(Query|Mutation|Resolver)[^A-Za-z].*[{(]' \
       -e '\.(add|register|handle|on)\([[:space:]]*["'\''](GET|POST|PUT|PATCH|DELETE)["'\'']' \
       -e 'add_url_rule\(|add_route\(|add_api_route\(|\.add_(get|post|put|patch|delete)\('
# Rails DSL (`get "x"`, `resources :y`) only in routes files: the bare words also
# match Terraform `resource "aws_..."` and plenty of prose.
match_files '(^|/)routes(\.rb|/[^/]*\.rb)$' | LC_ALL=C tr '\n' '\0' > "$TMP/routes0"
SEARCH_IN "$TMP/routes0" -e '^[[:space:]]*(get|post|put|patch|delete|match|root|resources?|namespace|scope)[[:space:]]*[("'\'':]'
} | head -60 | cut -c1-300 | clean
# Hand-written routers (router.add("GET", "/x", h)) and Flask/aiohttp add_url_rule/add_route
# are covered by the last two patterns above.
if match_files '\.php$' >/dev/null; then
  echo "PHP page entry points (each file under public/web/www is its own route):"
  match_files '(^|/)(public|web|www|htdocs)/[^/]*\.php$' | head -30 | clean
fi

hr "Auth-related code (matching lines per file, most first; top 30)"
# Ranked by number of matching lines so the files that implement auth come before
# the ones that merely mention a session.
SEARCH -i -c -e 'jwt|jsonwebtoken|passport|next-auth|authlib|oauth|openid|bcrypt|argon2|scrypt|pbkdf2|session|csrf|cors|set-cookie|password' \
  | awk -F: '{ n = $NF; sub(/:[0-9]+$/, ""); if (n > 0) printf "%5d  %s\n", n, $0 }' \
  | LC_ALL=C sort -k1,1nr -k2 | head -30 | clean

hr "LLM / AI usage (first 20)"
SEARCH -i -l -e 'openai|anthropic|langchain|llama_index|ChatCompletion|messages\.create|generateText|embedding|vectorstore|pinecone|chroma|weaviate|mcp|chat/completions|/v1/messages|tool_calls|tool_use|function_call|llm' \
  | sort -u | head -20 | clean
# Which agent parts exist decides which sections of references/llm-and-ai-apps.md to read.
# Test and fixture files are left out; up to 3 example files per part.
echo "Agent parts seen (section of llm-and-ai-apps.md to read):"
part() {  # $1 = label, $2 = ERE (no \b, \s or \w: must also work with grep -E)
  local hits
  hits="$(SEARCH -i -l -e "$2" | grep -v -E '(^|/)(tests?|__tests__|spec|fixtures?)/|[._](test|spec)\.' | sort -u | head -3 | tr '\n' ' ')"
  if [ -n "$hits" ]; then printf '  - %s: %s\n' "$1" "$hits" | clean; fi
}
part "agent loop or tool registry (the two tables, section 11)" 'tool_calls|toolcalls|tool_use|register_?tool|registry\.register|tool_registry'
part "MCP client: consumes servers (section 10)" 'mcp_?servers|StdioClientTransport|StdioServerParameters|tools/list|sampling/createMessage'
part "MCP server: implements one (section 10)" 'FastMCP|McpServer|@mcp\.tool|tools/call|StreamableHTTPServerTransport'
part "agent-to-agent endpoint (section 12)" 'well-known/agent|agent_?card|a2a/'
part "plugin or tool-pack loader (section 13)" 'plugins?[._]?(load|install)|(load|install)_?plugin|manifest_?url'

hr "Installed security tools"
# Same list as references/tooling.md (ground rule 1). Package managers are not
# security tools and are not listed.
for t in semgrep codeql bandit gosec govulncheck brakeman osv-scanner pip-audit bundle-audit cargo-audit trivy grype syft cdxgen gitleaks trufflehog checkov kics hadolint kube-linter kubescape zizmor actionlint zap.sh nuclei; do
  if have "$t"; then echo "  [x] $t"; else echo "  [ ] $t"; fi
done

echo
echo "Recon complete. Next: build the attack-surface map (SKILL.md Phase 2)."
