#!/usr/bin/env bash
# Builds everything, deploys it to the local kind cluster and runs every E2E suite, in one go:
#   portal build -> e2e-test.sh (mvn package, docker images, kind bootstrap, security suite)
#   -> portal-e2e.sh (Playwright against the real stack) -> summary.
#
#   ./deploy/kind/run-all.sh [--unit] [--fresh] [--down] [--skip-portal]
#
#   --unit         also run the unit tests first (mvn test, portal vitest)
#   --fresh        delete the kind cluster first and start from a new one
#   --down         delete the kind cluster at the end
#   --skip-portal  skip the portal build and its browser tests
#
# Stops the dev-setup and deploy/local stacks first (their data is kept): they use the same ports.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
CLUSTER=smtp-proxy-e2e
NS=smtp-e2e

UNIT=0 FRESH=0 DOWN=0 PORTAL=1
usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; }
for arg in "$@"; do
  case "$arg" in
    --unit) UNIT=1 ;;
    --fresh) FRESH=1 ;;
    --down) DOWN=1 ;;
    --skip-portal) PORTAL=0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

mkdir -p "${ROOT}/reports"
LOG="${ROOT}/reports/e2e-all-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee "$LOG") 2>&1
cd "$ROOT"

declare -a NAMES=() RESULTS=() TIMES=()
FAILED=0

log() { printf '\n[all] %s\n' "$*"; }
record() { NAMES+=("$1"); RESULTS+=("$2"); TIMES+=("$3"); }
skip() { record "$1" SKIP -; log "- $1 (skipped: $2)"; }

# run_step NAME CMD...: runs CMD, records PASS/FAIL and its duration. Returns CMD's status.
run_step() {
  local name="$1"; shift
  local start=$SECONDS status
  log "▶ ${name}"
  "$@"
  status=$?
  local took=$((SECONDS - start))
  if [[ $status -eq 0 ]]; then
    record "$name" PASS "${took}s"; log "✔ ${name} (${took}s)"
  else
    record "$name" FAIL "${took}s"; log "✘ ${name} (exit ${status}, ${took}s)"; FAILED=1
  fi
  return $status
}

summary() {
  local i report
  printf '\n[all] ===================== Summary =====================\n'
  for i in "${!NAMES[@]}"; do
    printf '  %-5s %8s  %s\n' "${RESULTS[$i]}" "${TIMES[$i]}" "${NAMES[$i]}"
  done
  report="$(ls -td "${ROOT}"/reports/e2e-kind-*/ 2>/dev/null | head -1)"
  [[ -n "$report" && -f "${report}e2e-report.html" ]] && printf '  Security report: %se2e-report.html\n' "$report"
  printf '  Full log:        %s\n' "$LOG"
  if [[ $FAILED -eq 0 ]]; then printf '[all] ALL PASSED\n'; else printf '[all] FAILURES (see above)\n'; fi
}
abort() { summary; exit 1; }

# ---- 1. Preflight -------------------------------------------------------------------------------
preflight() {
  local missing=() b
  for b in mvn docker kind kubectl jq curl swaks timeout npm npx; do
    command -v "$b" >/dev/null 2>&1 || missing+=("$b")
  done
  if ((${#missing[@]})); then echo "missing tools: ${missing[*]}" >&2; return 1; fi
  docker info >/dev/null 2>&1 || { echo "cannot reach the Docker daemon" >&2; return 1; }
}
run_step "Preflight (tools, Docker)" preflight || abort

# ---- 2. Free the shared ports -------------------------------------------------------------------
run_step "Stop dev-setup and deploy/local stacks" "${ROOT}/dev-setup/stop-local-stacks.sh" || abort

# ---- 3. Unit tests ------------------------------------------------------------------------------
if [[ $UNIT -eq 1 ]]; then
  run_step "Unit tests (mvn test)" mvn --batch-mode test
  run_step "Portal unit tests (vitest)" npm --prefix portal test
else
  skip "Unit tests" "no --unit"
fi

# ---- 4. Portal build ----------------------------------------------------------------------------
portal_build() {
  if [[ ! -d portal/node_modules ]]; then npm --prefix portal ci || return 1; fi
  npm --prefix portal run build || return 1
  (cd portal && npx playwright install chromium)
}
if [[ $PORTAL -eq 1 ]]; then
  run_step "Portal build + Playwright chromium" portal_build || abort
else
  skip "Portal build" "--skip-portal"
fi

# ---- 5./6. Cluster state ------------------------------------------------------------------------
cluster_exists() { grep -qx "$CLUSTER" < <(kind get clusters 2>/dev/null); }

if [[ $FRESH -eq 1 ]] && cluster_exists; then
  run_step "Delete kind cluster (--fresh)" "${HERE}/bootstrap.sh" down || abort
fi

# portal-e2e.sh points the proxy at the API for its policy; kubectl apply keeps those env vars,
# so take them off again before the security suite, which expects the file policy.
reset_proxy_env() {
  kubectl config use-context "kind-${CLUSTER}" >/dev/null || return 1
  if kubectl -n "$NS" get deploy smtp-proxy >/dev/null 2>&1; then
    kubectl -n "$NS" set env deploy/smtp-proxy SMTP_POLICY_API_URL- SMTP_POLICY_API_KEY- >/dev/null
  fi
}
if cluster_exists; then
  run_step "Reset proxy policy source from last portal run" reset_proxy_env || abort
fi

# ---- 7. Build images, deploy to kind, security suite -------------------------------------------
run_step "Build + deploy + security E2E (e2e-test.sh)" "${HERE}/e2e-test.sh"

# ---- 8. Portal browser tests against the stack --------------------------------------------------
stack_up() {
  [[ "$(kubectl -n "$NS" get deploy management-api -o jsonpath='{.status.availableReplicas}' 2>/dev/null)" -ge 1 ]] 2>/dev/null
}
if [[ $PORTAL -eq 0 ]]; then
  skip "Portal E2E" "--skip-portal"
elif ! stack_up; then
  skip "Portal E2E" "the stack did not come up"; FAILED=1
else
  run_step "Portal E2E (portal-e2e.sh)" "${HERE}/portal-e2e.sh"
fi

# ---- 9. Teardown --------------------------------------------------------------------------------
if [[ $DOWN -eq 1 ]]; then
  run_step "Delete kind cluster (--down)" "${HERE}/bootstrap.sh" down
fi

summary
exit $FAILED
