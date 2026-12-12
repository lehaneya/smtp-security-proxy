#!/usr/bin/env bash
# Run the whole SMTP proxy stack locally in Docker for manual testing. See README.md.
#
#   ./dev-setup/dev.sh up [--no-build]  build images, start everything, seed the dev tenant
#   ./dev-setup/dev.sh samples          send one of each sample message (see README.md)
#   ./dev-setup/dev.sh status           containers, health and URLs
#   ./dev-setup/dev.sh logs [service]   follow logs (default: smtp-proxy)
#   ./dev-setup/dev.sh policy           put dev-setup/policy.yaml back as the dev policy
#   ./dev-setup/dev.sh clear            empty both Mailpit inboxes
#   ./dev-setup/dev.sh down             stop everything, keep data
#   ./dev-setup/dev.sh reset            stop everything and delete all data (DB, quarantine)
#
# Only one of dev-setup and deploy/local can run at a time (same ports); up refuses while
# deploy/local is running. ./dev-setup/stop-local-stacks.sh stops either.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
STATE="$HERE/.state"
COMPOSE=(docker compose -f "$HERE/compose.yaml")
# shellcheck source=stacks.sh
source "$HERE/stacks.sh"

CUSTOMER_ID=dev
MGMT_URL=http://localhost:8080
MGMT_KEY=mgmt-api-dev-key
QUAR_URL=http://localhost:8081
METRICS_URL=http://localhost:9080
IN_API=http://localhost:8026/api/v1
OUT_API=http://localhost:8027/api/v1
SMTP_USER=dev
SMTP_PASS=dev-password-1

log()  { printf '\033[1;34m[dev]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[dev] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }
api()  { curl -fsS -H "X-API-Key: $MGMT_KEY" "$@"; }

need() { for b in "$@"; do command -v "$b" >/dev/null || die "missing '$b' on PATH"; done; }

wait_http() { # url what [seconds]
  local i
  for ((i = 0; i < ${3:-180}; i += 2)); do
    curl -fs -o /dev/null "$1" 2>/dev/null && return 0
    sleep 2
  done
  die "$2 did not come up at $1 (./dev-setup/dev.sh logs ${4:-})"
}

wait_healthy() { # service seconds
  local id s i
  id="$("${COMPOSE[@]}" ps -q "$1")"
  for ((i = 0; i < $2; i += 5)); do
    s="$(docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || echo none)"
    [[ "$s" == healthy ]] && return 0
    sleep 5
  done
  die "$1 is not healthy after $2 s (./dev-setup/dev.sh logs $1)"
}

build_portal() {
  log "building the portal (npm)"
  ( cd "$ROOT/portal"
    [[ -d node_modules ]] || npm ci --no-audit --no-fund
    npm run build --silent )
}

cmd_up() {
  need docker curl jq
  if local_stack_running || [[ -n "$(local_proxy_pids)" ]]; then
    die "deploy/local is running and uses the same ports; stop it with: ./dev-setup/stop-local-stacks.sh local"
  fi
  local build=1
  [[ "${1:-}" == "--no-build" ]] && build=0
  mkdir -p "$STATE"

  if ((build)); then
    need npm
    build_portal
    log "building service images (first build downloads Maven dependencies, ~5 min)"
    "${COMPOSE[@]}" build management-api quarantine-service ai-gateway smtp-proxy portal
  else
    [[ -f "$ROOT/portal/dist/index.html" ]] || build_portal
  fi

  log "starting infrastructure and services (proxy starts after seeding)"
  "${COMPOSE[@]}" up -d --remove-orphans \
    postgres s3 clamav presidio-analyzer mail-inbound mail-outbound mock-oidc \
    management-api quarantine-service ai-gateway portal

  wait_http "$MGMT_URL/actuator/health/readiness" management-api 240 management-api
  wait_http "$QUAR_URL/actuator/health/readiness" quarantine-service 240 quarantine-service
  seed

  log "waiting for ClamAV signatures (first start downloads them: 2-10 min)"
  wait_healthy clamav 900
  wait_http http://localhost:5002/health presidio-analyzer 300 presidio-analyzer

  log "starting smtp-proxy"
  "${COMPOSE[@]}" up -d smtp-proxy
  wait_http "$METRICS_URL/healthz" "smtp-proxy (healthy once its policy loads)" 180 smtp-proxy
  print_urls
}

# Idempotent: creates what is missing, never overwrites a policy you edited in the portal.
seed() {
  log "seeding tenant '$CUSTOMER_ID'"
  api -X PUT -H 'Content-Type: application/json' \
    --data '{"displayName":"Dev Company","contactEmail":"it@dev.test"}' \
    "$MGMT_URL/api/v1/customers/$CUSTOMER_ID" >/dev/null

  if curl -fs -o /dev/null -H "X-API-Key: $MGMT_KEY" "$MGMT_URL/api/v1/policies/$CUSTOMER_ID"; then
    log "  policy exists, left as is (./dev-setup/dev.sh policy resets it)"
  else
    put_policy
  fi
  put_ai_plan

  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' -H "X-API-Key: $MGMT_KEY" -H 'Content-Type: application/json' \
    --data "$(jq -cn --arg u "$SMTP_USER" --arg p "$SMTP_PASS" '{username:$u,password:$p}')" \
    "$MGMT_URL/api/v1/customers/$CUSTOMER_ID/smtp-users")"
  case "$code" in
    201) log "  SMTP user $SMTP_USER created" ;;
    409) log "  SMTP user $SMTP_USER exists" ;;
    *)   die "creating SMTP user: HTTP $code" ;;
  esac

  # Tenant key the proxy uses to poll its policy and SMTP users. Reused while it still works.
  local key=""
  [[ -f "$STATE/proxy.env" ]] && key="$(sed -n 's/^SMTP_POLICY_API_KEY=//p' "$STATE/proxy.env")"
  if [[ -n "$key" ]] && curl -fs -o /dev/null -H "X-API-Key: $key" "$MGMT_URL/api/v1/policies/$CUSTOMER_ID"; then
    log "  proxy tenant key still valid"
  else
    key="$(api -X POST -H 'Content-Type: application/json' --data '{"description":"dev-setup proxy"}' \
      "$MGMT_URL/admin/v1/tenants/$CUSTOMER_ID/api-keys" | jq -r .key)"
    [[ -n "$key" && "$key" != null ]] || die "could not issue a tenant key"
    printf 'SMTP_POLICY_API_KEY=%s\n' "$key" >"$STATE/proxy.env"
    chmod 600 "$STATE/proxy.env"
    log "  proxy tenant key issued"
  fi
}

# AI add-on for the dev tenant (10e): without a budget the gateway answers NO_AI_ADDON.
put_ai_plan() {
  api -X PUT -H 'Content-Type: application/json' --data '{"tier":"dev","monthlyTokens":5000000}' \
    "$MGMT_URL/admin/v1/tenants/$CUSTOMER_ID/ai-plan" >/dev/null
  log "  AI add-on: 5,000,000 tokens a month"
}

put_policy() {
  api -X PUT -H 'Content-Type: application/yaml' --data-binary @"$HERE/policy.yaml" \
    "$MGMT_URL/api/v1/policies/$CUSTOMER_ID" >/dev/null
  log "  policy set from dev-setup/policy.yaml"
}

cmd_policy() { need curl; put_policy; log "the proxy picks it up within ~10 s"; }

cmd_samples() {
  need swaks curl jq
  local tag dir out
  tag="$(date +%H%M%S)"
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' RETURN
  # EICAR: the standard antivirus test string, harmless by design.
  printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' >"$dir/eicar.com"
  # Minimal PE header so Tika types it as a Windows executable.
  { printf 'MZ'; head -c 58 /dev/zero; printf '\x40\0\0\0PE\0\0'; } >"$dir/setup.exe"

  inbound()  { swaks --server localhost:2525 --helo sender.test --from alice@external.test \
                 --to bob@dev.test --timeout 60 "$@" 2>&1 || true; }
  outbound() { swaks --server localhost:2587 --helo laptop.dev.test -a PLAIN -au "$SMTP_USER" -ap "$SMTP_PASS" \
                 --from bob@dev.test --to carol@external.test --timeout 60 "$@" 2>&1 || true; }
  # The last server reply other than the 221 to QUIT: the verdict on the message.
  result()   { local r; r="$(grep -E '^<[-*~ ]+[0-9]{3} ' <<<"$1" | grep -v ' 221 ' | tail -n 1 | sed -E 's/^<[-*~ ]+//' || true)"
               printf '  %-34s %s\n' "$2" "${r:-no SMTP reply (see logs)}"; }

  log "sending samples (subjects end in $tag)"
  out="$(inbound --header "Subject: [$tag] inbound clean" --body "Lunch on Friday?")"
  result "$out" "inbound clean"
  out="$(inbound --header "Subject: [$tag] inbound card" --body "My card is 4111 1111 1111 1111, exp 12/28.")"
  result "$out" "inbound card number"
  out="$(inbound --header "Subject: [$tag] inbound SSN" --body "My SSN is 536-90-4399, please update HR.")"
  result "$out" "inbound SSN"
  out="$(inbound --header "Subject: [$tag] inbound EICAR" --attach-type application/octet-stream --attach @"$dir/eicar.com")"
  result "$out" "inbound EICAR attachment"
  out="$(inbound --header "Subject: [$tag] inbound exe" --attach-type application/octet-stream --attach @"$dir/setup.exe")"
  result "$out" "inbound .exe attachment"
  out="$(outbound --header "Subject: [$tag] outbound clean" --body "Invoice attached next week.")"
  result "$out" "outbound clean"
  out="$(outbound --header "Subject: [$tag] outbound card" --body "Customer card 4111 1111 1111 1111 exp 12/28")"
  result "$out" "outbound card number"
  out="$(swaks --server localhost:2587 --helo laptop.dev.test --from bob@dev.test --to carol@external.test \
           --header "Subject: [$tag] outbound no auth" 2>&1 || true)"
  result "$out" "outbound without AUTH"

  echo
  echo "  Expected: clean → 250 and delivered; inbound card → 250, delivered with X-DLP-Alert;"
  echo "  inbound SSN and outbound card → 250 but quarantined; EICAR and .exe → 550;"
  echo "  outbound without AUTH → 530."
  echo
  echo "  Delivered inbound : http://localhost:8026"
  echo "  Delivered outbound: http://localhost:8027"
  echo "  Quarantine        : http://localhost:3000/c/$CUSTOMER_ID/quarantine"
}

cmd_clear() {
  curl -fsS -X DELETE "$IN_API/messages" >/dev/null
  curl -fsS -X DELETE "$OUT_API/messages" >/dev/null
  log "both Mailpit inboxes cleared"
}

print_urls() {
  cat <<EOF

  Portal (UI)          http://localhost:3000            sign in: see dev-setup/README.md
  Inbound mailbox      http://localhost:8026            (Mailpit: mail the proxy delivered inbound)
  Outbound mailbox     http://localhost:8027            (Mailpit: mail the proxy sent outbound)
  Management API       http://localhost:8080/swagger-ui.html   X-API-Key: $MGMT_KEY
  Quarantine service   http://localhost:8081            X-API-Key: quarantine-dev-key
  Proxy metrics        http://localhost:9080/actuator/prometheus
  Postgres             localhost:15432                  smtp_proxy / smtp_proxy

  SMTP inbound         localhost:2525   (no AUTH)
  SMTP outbound        localhost:2587   (AUTH PLAIN $SMTP_USER / $SMTP_PASS)

  Try it:  ./dev-setup/dev.sh samples
EOF
}

cmd_status() {
  "${COMPOSE[@]}" ps --format 'table {{.Service}}\t{{.Status}}'
  local h
  h="$(curl -s -o /dev/null -w '%{http_code}' "$METRICS_URL/healthz" || true)"
  echo
  echo "smtp-proxy /healthz: $h (200 = policy loaded)"
  print_urls
}

case "${1:-}" in
  up)      shift; cmd_up "$@" ;;
  seed)    seed ;;
  samples) cmd_samples ;;
  policy)  cmd_policy ;;
  status)  cmd_status ;;
  logs)    shift; "${COMPOSE[@]}" logs -f --tail=200 "${@:-smtp-proxy}" ;;
  clear)   cmd_clear ;;
  down)    "${COMPOSE[@]}" down ;;
  reset)   "${COMPOSE[@]}" down
           docker volume rm -f smtp-proxy-dev_postgres-data smtp-proxy-dev_s3mock-data smtp-proxy-dev_s3-data >/dev/null
           rm -rf "$STATE"; log "database, quarantine and tenant key deleted (ClamAV signatures kept)" ;;
  *)       sed -n '2,14p' "$0"; exit 1 ;;
esac
