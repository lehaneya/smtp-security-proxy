#!/usr/bin/env bash
# Phase 9f: the portal's browser tests against the real stack on kind.
#   ./bootstrap.sh up  (with :local images; RESET_DBS=1 for a clean start), then this.
# Seeds e2e_customer with a commented YAML policy, points the kind proxy at the API for its
# policy (with a tenant key), sends 30 messages that are quarantined, then runs
# portal/playwright.kind.config.ts: sign-in through the mock OpenID provider, a form edit that
# keeps the comments and reaches the proxy (smtp_policy_version), paging and a bulk release.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PORTAL="$(cd "${HERE}/../../portal" && pwd)"
NS=smtp-e2e
CUSTOMER_ID="${CUSTOMER_ID:-e2e_customer}"
MGMT_KEY="${MGMT_KEY:-mgmt-api-dev-key}"
# management-api serves HTTPS with the internal CA (Phase 12, #76): curl and Node (the portal's
# preview proxy and the tests) trust it through these two variables.
export CURL_CA_BUNDLE="${HERE}/.internal-ca.crt" NODE_EXTRA_CA_CERTS="${HERE}/.internal-ca.crt"
export MGMT_URL=https://127.0.0.1:18080 METRICS_URL=http://127.0.0.1:19080 MAILHOG_URL=http://127.0.0.1:18025
export OIDC_ISSUER=http://localhost:18090/default CUSTOMER_ID MGMT_KEY
SMTP_PORT=12525
PIDS=()

log() { printf '[portal-e2e] %s\n' "$*"; }
die() { printf '[portal-e2e] ERROR: %s\n' "$*" >&2; exit 1; }
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
[[ -s "$CURL_CA_BUNDLE" ]] || die "missing ${CURL_CA_BUNDLE}: run ./bootstrap.sh up first"

for b in kubectl curl jq swaks npx; do command -v "$b" >/dev/null || die "missing $b"; done

forward() { # local remote service
  kubectl -n "$NS" port-forward "svc/$3" "$1:$2" >/dev/null 2>&1 &
  PIDS+=("$!")
}
wait_http() {
  local i
  for i in $(seq 1 60); do curl -fsS -o /dev/null "$1" 2>/dev/null && return; sleep 1; done
  die "$1 not reachable"
}
api() { curl -fsS -H @<(printf 'X-API-Key: %s\n' "$MGMT_KEY") "$@"; }

forward 18080 8080 management-api
forward 18090 8080 mock-oidc
forward 18025 8025 mailhog
wait_http "${MGMT_URL}/actuator/health"
wait_http "${OIDC_ISSUER}/.well-known/openid-configuration"

log "customer ${CUSTOMER_ID} and its policy"
api -X PUT -H 'Content-Type: application/json' \
  --data '{"displayName":"Portal E2E","contactEmail":"it@e2e.example"}' "${MGMT_URL}/api/v1/customers/${CUSTOMER_ID}" >/dev/null
api -X DELETE "${MGMT_URL}/api/v1/policies/${CUSTOMER_ID}" >/dev/null 2>&1 || true
api -X PUT -H 'Content-Type: application/yaml' --data-binary @- "${MGMT_URL}/api/v1/policies/${CUSTOMER_ID}" >/dev/null <<YAML
# Portal e2e policy: keep this comment
customerId: ${CUSTOMER_ID}
scanning:
  clamav:
    enabled: true
    timeout: PT10S
  presidio:
    enabled: true
    entities: [CREDIT_CARD]
    confidenceThreshold: 0.5
    timeout: PT10S
rules:
  - name: quarantine-pii   # card numbers are held
    condition: PII_DETECTED
    action: QUARANTINE
relay:
  upstreamHost: mailhog
  upstreamPort: 1025
quarantine:
  retentionDays: 30   # held mail is kept this long
YAML

log "proxy polls the API for its policy"
key="$(api -X POST -H 'Content-Type: application/json' --data '{"description":"portal-e2e"}' \
  "${MGMT_URL}/admin/v1/tenants/${CUSTOMER_ID}/api-keys" | jq -r .key)"
[[ -n "$key" && "$key" != null ]] || die "could not issue a tenant key"
kubectl -n "$NS" create secret generic smtp-proxy-policy-key --from-literal=api-key="$key" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n "$NS" set env deploy/smtp-proxy \
  SMTP_POLICY_API_URL="https://management-api:8080/api/v1/policies/${CUSTOMER_ID}" \
  SMTP_POLICY_REFRESH_SECONDS=5 >/dev/null
kubectl -n "$NS" set env deploy/smtp-proxy --from=secret/smtp-proxy-policy-key --prefix=SMTP_POLICY_ >/dev/null
# --from=secret maps api-key to SMTP_POLICY_API_KEY.
kubectl -n "$NS" rollout status deploy/smtp-proxy --timeout=300s
forward "$SMTP_PORT" 2525 smtp-proxy
forward 19080 8080 smtp-proxy
wait_http "${METRICS_URL}/actuator/prometheus"
for _ in $(seq 1 30); do
  grep -qE '^smtp_policy_version(\{[^}]*\})? [1-9]' <<<"$(curl -fsS "${METRICS_URL}/actuator/prometheus")" && break
  sleep 2
done

log "30 messages to quarantine"
api -X POST -H 'Content-Type: application/json' --data "$(api "${MGMT_URL}/api/v1/quarantine/${CUSTOMER_ID}?size=100" \
  | jq '{ids: [.content[].id]}')" "${MGMT_URL}/api/v1/quarantine/${CUSTOMER_ID}/delete" >/dev/null 2>&1 || true
for i in $(seq 1 30); do
  swaks --to "finance@e2e.example" --from "sender${i}@example.net" --server "127.0.0.1:${SMTP_PORT}" \
    --helo e2e.local --header "Subject: Portal e2e ${i}" \
    --body "Card 4111 1111 1111 1111 exp 12/28, ref ${i}" --timeout 90 >/dev/null
done
held=0
for _ in $(seq 1 60); do
  held="$(api "${MGMT_URL}/api/v1/quarantine/${CUSTOMER_ID}?size=1" | jq '.page.totalElements')"
  [[ "$held" -ge 30 ]] && break
  sleep 2
done
[[ "$held" -eq 30 ]] || die "expected 30 held messages, found ${held}"

log "browser tests"
cd "$PORTAL"
[[ -f dist/index.html ]] || npm run build
npx playwright test -c playwright.kind.config.ts
