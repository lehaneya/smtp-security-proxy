#!/usr/bin/env bash
# Full-stack local E2E security checks for the kind deployment.
set -euo pipefail

CLUSTER="${CLUSTER:-smtp-proxy-e2e}"
NS="${NS:-smtp-e2e}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

SMTP_PORT="${SMTP_PORT:-12525}"
MGMT_PORT="${MGMT_PORT:-18080}"
QUARANTINE_PORT="${QUARANTINE_PORT:-18081}"
MAILHOG_PORT="${MAILHOG_PORT:-18025}"
METRICS_PORT="${METRICS_PORT:-19080}"
AI_PORT="${AI_PORT:-18443}"

MGMT_KEY="${MGMT_KEY:-mgmt-api-dev-key}"
QUARANTINE_KEY="${QUARANTINE_KEY:-quarantine-dev-key}"
CUSTOMER_ID="${CUSTOMER_ID:-e2e_customer}"
ALT_CUSTOMER_ID="${ALT_CUSTOMER_ID:-other_customer}"
RUN_ID="$(date +%s)"
MGMT_CUSTOMER_ID="${MGMT_CUSTOMER_ID:-e2e_mgmt_${RUN_ID}}"
RUN_STARTED_AT="$(date -Iseconds)"
REPORT_DIR="${REPORT_DIR:-${ROOT}/reports/e2e-kind-${RUN_ID}}"
RUN_LOG="${REPORT_DIR}/run.log"
REPORT_HTML="${REPORT_DIR}/e2e-report.html"
REPORT_PDF="${REPORT_DIR}/e2e-report.pdf"
TEST_RESULTS_TSV="${REPORT_DIR}/test-results.tsv"

# management-api and quarantine-service serve HTTPS with the internal CA (Phase 12, #76); their
# kind certificates also name 127.0.0.1, so curl verifies them through the port-forward.
MGMT_URL="https://127.0.0.1:${MGMT_PORT}"
QUARANTINE_URL="https://127.0.0.1:${QUARANTINE_PORT}"
AI_URL="https://127.0.0.1:${AI_PORT}"
export CURL_CA_BUNDLE="${CURL_CA_BUNDLE:-${ROOT}/deploy/kind/.internal-ca.crt}"
MAILHOG_URL="http://127.0.0.1:${MAILHOG_PORT}"
METRICS_URL="http://127.0.0.1:${METRICS_PORT}"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/smtp-proxy-e2e.XXXXXX")"
declare -a PORT_FORWARD_PIDS=()

mkdir -p "$REPORT_DIR"
exec > >(tee "$RUN_LOG") 2>&1
printf 'status\tname\tdetails\n' >"$TEST_RESULTS_TSV"

log() {
  printf '[e2e] %s\n' "$*"
}

sanitize_tsv_field() {
  local value="$1"
  value="${value//$'\t'/ }"
  value="${value//$'\r'/ }"
  value="${value//$'\n'/\\n}"
  printf '%s' "$value"
}

record_test_result() {
  local status="$1"
  local name="$2"
  local details="$3"
  printf '%s\t%s\t%s\n' \
    "$(sanitize_tsv_field "$status")" \
    "$(sanitize_tsv_field "$name")" \
    "$(sanitize_tsv_field "$details")" >>"$TEST_RESULTS_TSV"
}

fail() {
  local message="$*"
  if [[ -n "${CURRENT_TEST:-}" ]]; then
    record_test_result "FAIL" "$CURRENT_TEST" "$message"
  else
    record_test_result "FAIL" "Harness failure" "$message"
  fi
  printf '[e2e] FAIL: %s\n' "$message" >&2
  exit 1
}

fail_test() {
  local name="$1"
  local details="$2"
  record_test_result "FAIL" "$name" "$details"
  printf '[e2e] FAIL: %s: %s\n' "$name" "$details" >&2
  exit 1
}

run_root_step() {
  local name="$1"
  shift
  set +e
  (cd "$ROOT" && "$@")
  local status=$?
  set -e
  if [[ "$status" -eq 0 ]]; then
    record_test_result "PASS" "$name" "Command completed successfully."
  else
    fail_test "$name" "Command exited with status ${status}."
  fi
}

cleanup() {
  local pid
  if [[ "${CLAMAV_SCALED_DOWN:-0}" == "1" ]]; then
    kubectl -n "$NS" scale deploy/clamav --replicas=1 >/dev/null 2>&1 || true
  fi
  for pid in "${PORT_FORWARD_PIDS[@]:-}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  rm -rf "$WORK_DIR"
}

html_escape() {
  sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g' \
    -e "s/'/\&#39;/g"
}

capture_file_tail_html() {
  local file="$1"
  local lines="${2:-80}"
  if [[ -s "$file" ]]; then
    # Spring Boot logs its generated default password at startup: keep it out of the report.
    tail -n "$lines" "$file" \
      | sed -E 's/(generated security password: )[0-9a-fA-F-]+/\1[REDACTED]/' \
      | html_escape
  else
    printf 'No data captured.'
  fi
}

collect_report_artifacts() {
  set +e
  if command -v kubectl >/dev/null 2>&1; then
    kubectl -n "$NS" get pods,deploy,rs -o wide >"${REPORT_DIR}/k8s-status.txt" 2>&1
    kubectl -n "$NS" logs deploy/management-api --tail=240 >"${REPORT_DIR}/management-api.log" 2>&1
    kubectl -n "$NS" logs deploy/quarantine-service --tail=180 >"${REPORT_DIR}/quarantine-service.log" 2>&1
    kubectl -n "$NS" logs deploy/smtp-proxy --tail=180 >"${REPORT_DIR}/smtp-proxy.log" 2>&1

    local pod
    for pod in $(kubectl -n "$NS" get pods -l app=management-api -o name 2>/dev/null); do
      kubectl -n "$NS" logs "$pod" --previous --tail=260 >>"${REPORT_DIR}/management-api-previous.log" 2>&1
    done
  fi
  set -e
}

detected_findings_html() {
  local findings=""
  if grep -Rqi "permission denied.*docker API\\|permission denied.*docker.sock" "$REPORT_DIR" 2>/dev/null; then
    findings+="<li><strong>Environment:</strong> Docker access failed without elevated permissions. The suite requires access to the Docker daemon to build and load local images.</li>"
  fi
  if grep -Rqi "quarantine tenant provisioning.*expected HTTP 201, got 404" "$REPORT_DIR" 2>/dev/null; then
    findings+="<li><strong>Deployment freshness:</strong> The kind stack served an old quarantine-service image that did not expose the expected tenant admin route. Restart app deployments after loading <code>:local</code> images or use immutable image tags.</li>"
  fi
  if grep -Rqi "FlywayValidateException\\|Migration checksum mismatch" "$REPORT_DIR" 2>/dev/null; then
    findings+="<li><strong>Database migration:</strong> management-api failed startup because Flyway detected a migration checksum mismatch in reused kind Postgres state. Reset local E2E databases or use forward-only migrations.</li>"
  fi
  if grep -Rqi "CrashLoopBackOff" "$REPORT_DIR" 2>/dev/null; then
    findings+="<li><strong>Kubernetes rollout:</strong> At least one pod entered <code>CrashLoopBackOff</code>; see Kubernetes status and service logs in this report directory.</li>"
  fi
  if grep -Rqi "quarantine.admin.url is not set" "$REPORT_DIR" 2>/dev/null; then
    findings+="<li><strong>Tenant provisioning:</strong> management-api is not configured to call quarantine-service for tenant lifecycle events in kind.</li>"
  fi
  if [[ -z "$findings" ]]; then
    findings="<li>No product or environment bugs were detected from captured logs.</li>"
  fi
  printf '%s\n' "$findings"
}

test_result_counts_html() {
  local passed=0
  local failed=0
  local total=0
  local status name details
  while IFS=$'\t' read -r status name details; do
    [[ "$status" == "status" ]] && continue
    ((total += 1))
    if [[ "$status" == "PASS" ]]; then
      ((passed += 1))
    else
      ((failed += 1))
    fi
  done <"$TEST_RESULTS_TSV"

  printf '<tr><th>Individual Tests</th><td><code>%s</code></td></tr>\n' "$total"
  printf '<tr><th>Passed</th><td class="pass">%s</td></tr>\n' "$passed"
  printf '<tr><th>Failed</th><td class="fail">%s</td></tr>\n' "$failed"
}

test_results_rows_html() {
  local status name details status_class
  local index=0
  if [[ ! -s "$TEST_RESULTS_TSV" ]]; then
    printf '<tr><td colspan="4">No individual test results were recorded.</td></tr>\n'
    return
  fi
  while IFS=$'\t' read -r status name details; do
    [[ "$status" == "status" ]] && continue
    ((index += 1))
    status_class="fail"
    [[ "$status" == "PASS" ]] && status_class="pass"
    printf '<tr><td class="index-cell">%s</td><td class="status-cell %s">%s</td><td>%s</td><td>%s</td></tr>\n' \
      "$index" \
      "$status_class" \
      "$(printf '%s' "$status" | html_escape)" \
      "$(printf '%s' "$name" | html_escape)" \
      "$(printf '%s' "$details" | html_escape)"
  done <"$TEST_RESULTS_TSV"
}

generate_report() {
  local status="$1"
  local result_label="PASS"
  local result_class="pass"
  if [[ "$status" -ne 0 ]]; then
    result_label="FAIL"
    result_class="fail"
  fi

  local generated_at
  generated_at="$(date -Iseconds)"

  cat >"$REPORT_HTML" <<HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SMTP Mail Security Proxy - Kind E2E Report</title>
  <style>
    @page { size: A4 landscape; margin: 12mm; }
    body { font-family: Arial, sans-serif; color: #17202a; line-height: 1.35; margin: 0; font-size: 11px; }
    h1, h2 { color: #102a43; }
    h1 { font-size: 22px; margin-bottom: 4px; }
    h2 { font-size: 16px; margin-top: 20px; border-bottom: 1px solid #d9e2ec; padding-bottom: 4px; break-after: avoid; }
    table { border-collapse: collapse; width: 100%; margin: 10px 0 18px; }
    th, td { border: 1px solid #bcccdc; padding: 6px; vertical-align: top; font-size: 10px; overflow-wrap: anywhere; }
    th { background: #f0f4f8; text-align: left; }
    code, pre { font-family: "Liberation Mono", Consolas, monospace; font-size: 11px; }
    pre { background: #f7f9fb; border: 1px solid #d9e2ec; padding: 10px; white-space: pre-wrap; }
    .pass { color: #027a48; font-weight: bold; }
    .fail { color: #b42318; font-weight: bold; }
    .muted { color: #52606d; }
    .summary-table th { width: 140px; }
    .results-table { table-layout: fixed; }
    .results-table .index-col { width: 34px; }
    .results-table .status-col { width: 68px; }
    .results-table .test-col { width: 33%; }
    .index-cell, .status-cell { text-align: center; white-space: nowrap; overflow-wrap: normal; }
    .results-table tr { break-inside: avoid; }
  </style>
</head>
<body>
  <h1>SMTP Mail Security Proxy - Local Kind E2E Report</h1>
  <p class="muted">Started: ${RUN_STARTED_AT}<br>
  Generated: ${generated_at}<br>
  Repository: <code>${ROOT}</code><br>
  Harness: <code>deploy/kind/e2e-test.sh</code></p>

  <h2>Summary</h2>
  <table class="summary-table">
    <tr><th>Overall Result</th><td class="${result_class}">${result_label}</td></tr>
    <tr><th>Exit Code</th><td><code>${status}</code></td></tr>
$(test_result_counts_html)
    <tr><th>Report Directory</th><td><code>${REPORT_DIR}</code></td></tr>
    <tr><th>Raw Run Log</th><td><code>${RUN_LOG}</code></td></tr>
  </table>

  <h2>Bugs / Findings Detected</h2>
  <ul>
$(detected_findings_html)
  </ul>

  <h2>Individual Test Results</h2>
  <table class="results-table">
    <colgroup>
      <col class="index-col">
      <col class="status-col">
      <col class="test-col">
      <col>
    </colgroup>
    <tr><th>#</th><th>Status</th><th>Test</th><th>Details</th></tr>
$(test_results_rows_html)
  </table>

  <h2>Test Scope</h2>
  <table>
    <tr><th>Group</th><th>Coverage</th></tr>
    <tr><td>Build</td><td>Maven package and three local Docker images.</td></tr>
    <tr><td>Deployment</td><td>kind stack bootstrap, local image load, app rollout, and port-forward readiness.</td></tr>
    <tr><td>SMTP Security</td><td>Clean relay, EICAR rejection, credit-card/SSN quarantine, and envelope injection rejection.</td></tr>
    <tr><td>APIs</td><td>Management auth/policy lifecycle, quarantine auth/list/get/release/delete, tenant isolation.</td></tr>
    <tr><td>Observability</td><td>Health and Prometheus metrics availability.</td></tr>
  </table>

  <h2>Run Log Tail</h2>
  <pre>$(capture_file_tail_html "$RUN_LOG" 120)</pre>

  <h2>Kubernetes Status</h2>
  <pre>$(capture_file_tail_html "${REPORT_DIR}/k8s-status.txt" 180)</pre>

  <h2>management-api Logs</h2>
  <pre>$(capture_file_tail_html "${REPORT_DIR}/management-api.log" 120)</pre>

  <h2>management-api Previous Logs</h2>
  <pre>$(capture_file_tail_html "${REPORT_DIR}/management-api-previous.log" 120)</pre>

  <h2>smtp-proxy Logs</h2>
  <pre>$(capture_file_tail_html "${REPORT_DIR}/smtp-proxy.log" 100)</pre>

  <h2>quarantine-service Logs</h2>
  <pre>$(capture_file_tail_html "${REPORT_DIR}/quarantine-service.log" 100)</pre>
</body>
</html>
HTML

  if command -v libreoffice >/dev/null 2>&1; then
    local lo_home="${WORK_DIR}/libreoffice-home"
    local lo_runtime="${WORK_DIR}/libreoffice-runtime"
    mkdir -p "$lo_home" "$lo_runtime"
    HOME="$lo_home" XDG_RUNTIME_DIR="$lo_runtime" \
      libreoffice --headless --convert-to pdf --outdir "$REPORT_DIR" "$REPORT_HTML" >/dev/null 2>&1 || true
    local converted="${REPORT_DIR}/$(basename "${REPORT_HTML%.html}.pdf")"
    if [[ -f "$converted" && "$converted" != "$REPORT_PDF" ]]; then
      mv "$converted" "$REPORT_PDF"
    fi
  fi

  log "Report HTML: ${REPORT_HTML}"
  if [[ -f "$REPORT_PDF" ]]; then
    log "Report PDF:  ${REPORT_PDF}"
  else
    log "Report PDF was not generated; install/configure libreoffice to enable PDF export"
  fi
}

on_exit() {
  local status="$1"
  trap - EXIT
  set +e
  collect_report_artifacts
  generate_report "$status"
  cleanup
  exit "$status"
}
trap 'on_exit $?' EXIT

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' was not found"
}

assert_eq() {
  local expected="$1"
  local actual="$2"
  local message="$3"
  if [[ "$actual" == "$expected" ]]; then
    record_test_result "PASS" "$message" "Expected and got '${expected}'."
  else
    fail_test "$message" "Expected '${expected}', got '${actual}'."
  fi
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local message="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    record_test_result "PASS" "$message" "Output contained '${needle}'."
  else
    fail_test "$message" "Expected output to contain '${needle}'."
  fi
}

assert_status() {
  local expected="$1"
  local actual="$2"
  local message="$3"
  if [[ "$actual" == "$expected" ]]; then
    record_test_result "PASS" "$message" "Expected and got HTTP ${expected}."
  else
    fail_test "$message" "Expected HTTP ${expected}, got ${actual}."
  fi
}

assert_status_in() {
  local actual="$1"
  local message="$2"
  shift 2
  local expected
  for expected in "$@"; do
    if [[ "$actual" == "$expected" ]]; then
      record_test_result "PASS" "$message" "Expected HTTP one of [$*], got ${actual}."
      return 0
    fi
  done
  fail_test "$message" "Expected HTTP one of [$*], got ${actual}."
}

assert_auth_failure_status() {
  local actual="$1"
  local message="$2"
  if [[ "$actual" == "401" || "$actual" == "403" ]]; then
    record_test_result "PASS" "$message" "Expected HTTP 401/403, got ${actual}."
  else
    fail_test "$message" "Expected HTTP 401/403, got ${actual}."
  fi
}

wait_for_http() {
  local url="$1"
  local name="$2"
  local deadline=$((SECONDS + 120))
  until curl -fsS "$url" >/dev/null 2>&1; do
    (( SECONDS < deadline )) || fail_test "wait for ${name}" "Timed out waiting for ${url}."
    sleep 2
  done
  record_test_result "PASS" "wait for ${name}" "HTTP endpoint became ready at ${url}."
}

wait_for_tcp() {
  local port="$1"
  local name="$2"
  local deadline=$((SECONDS + 120))
  until timeout 2 bash -c ":</dev/tcp/127.0.0.1/${port}" >/dev/null 2>&1; do
    (( SECONDS < deadline )) || fail_test "wait for ${name}" "Timed out waiting for TCP port ${port}."
    sleep 2
  done
  record_test_result "PASS" "wait for ${name}" "TCP port ${port} accepted a connection."
}

start_port_forward() {
  local local_port="$1"
  local service="$2"
  local remote_port="$3"
  local log_file="${WORK_DIR}/port-forward-${service}-${local_port}.log"
  kubectl -n "$NS" port-forward "svc/${service}" "${local_port}:${remote_port}" >"$log_file" 2>&1 &
  local pid="$!"
  PORT_FORWARD_PIDS+=("$pid")
  sleep 0.5
  if ! kill -0 "$pid" >/dev/null 2>&1; then
    fail "port-forward for ${service} on ${local_port}:${remote_port} exited early: $(cat "$log_file")"
  fi
  record_test_result "PASS" "start port-forward for ${service}" "Forwarded 127.0.0.1:${local_port} to service ${service}:${remote_port}."
}

http_status() {
  curl -sS -o /dev/null -w '%{http_code}' "$@"
}

delete_mailhog_messages() {
  curl -fsS -X DELETE "${MAILHOG_URL}/api/v1/messages" >/dev/null
}

mailhog_count() {
  curl -fsS "${MAILHOG_URL}/api/v2/messages" | jq -r '.total'
}

mailhog_subject_count() {
  local subject="$1"
  curl -fsS "${MAILHOG_URL}/api/v2/messages" \
    | jq --arg subject "$subject" '[.items[]? | select((.Content.Headers.Subject // [""])[0] == $subject)] | length'
}

wait_for_mailhog_subject_count() {
  local subject="$1"
  local expected="$2"
  local deadline=$((SECONDS + 90))
  local actual
  until actual="$(mailhog_subject_count "$subject")" && [[ "$actual" == "$expected" ]]; do
    (( SECONDS < deadline )) || fail_test "MailHog subject count for ${subject}" "Timed out waiting for ${expected} delivered message(s); last count ${actual:-unknown}."
    sleep 2
  done
  record_test_result "PASS" "MailHog subject count for ${subject}" "Expected and observed ${expected} delivered message(s)."
}

quarantine_total() {
  local customer_id="$1"
  curl -fsS -H "X-API-Key: ${QUARANTINE_KEY}" \
    "${QUARANTINE_URL}/api/v1/quarantine/${customer_id}" | jq -r '.page.totalElements'
}

wait_for_quarantine_total() {
  local customer_id="$1"
  local expected="$2"
  local deadline=$((SECONDS + 120))
  local actual
  until actual="$(quarantine_total "$customer_id")" && [[ "$actual" == "$expected" ]]; do
    (( SECONDS < deadline )) || fail_test "quarantine total for ${customer_id}" "Timed out waiting for ${expected} quarantined message(s); last total ${actual:-unknown}."
    sleep 3
  done
  record_test_result "PASS" "quarantine total for ${customer_id}" "Expected and observed ${expected} quarantined message(s)."
}

latest_quarantine_id() {
  local customer_id="$1"
  curl -fsS -H "X-API-Key: ${QUARANTINE_KEY}" \
    "${QUARANTINE_URL}/api/v1/quarantine/${customer_id}?sort=receivedAt,desc" \
    | jq -r '.content[0].id'
}

send_mail() {
  local to="$1"
  local from="$2"
  local subject="$3"
  local body="$4"
  swaks --to "$to" --from "$from" \
    --server 127.0.0.1:"$SMTP_PORT" --helo e2e.local \
    --header "Subject: ${subject}" \
    --body "$body" \
    --timeout 90
}

send_mail_capture() {
  local to="$1"
  local from="$2"
  local subject="$3"
  local body="$4"
  set +e
  local output
  output="$(send_mail "$to" "$from" "$subject" "$body" 2>&1)"
  local status=$?
  set -e
  printf '%s' "$output"
  return "$status"
}

send_mail_expect_success() {
  local name="$1"
  shift
  set +e
  send_mail "$@" >/dev/null
  local status=$?
  set -e
  if [[ "$status" -eq 0 ]]; then
    record_test_result "PASS" "$name" "SMTP transaction completed successfully."
  else
    fail_test "$name" "SMTP transaction exited with status ${status}."
  fi
}

read_smtp_response() {
  local line
  local response=""
  while IFS= read -r -t 10 line <&3; do
    line="${line%$'\r'}"
    response+="${line}"$'\n'
    [[ "$line" =~ ^[0-9]{3}\  ]] && break
  done
  printf '%s' "$response"
}

test_smtp_envelope_injection_is_rejected() {
  CURRENT_TEST="percent-encoded SMTP envelope injection is rejected"
  local response
  exec 3<>"/dev/tcp/127.0.0.1/${SMTP_PORT}" || fail "could not open raw SMTP connection"
  read_smtp_response >/dev/null
  printf 'EHLO injection.local\r\n' >&3
  read_smtp_response >/dev/null
  printf 'MAIL FROM:<attacker%%0d%%0aRCPT TO:<victim@example.com>@example.com>\r\n' >&3
  response="$(read_smtp_response)"
  exec 3>&-
  assert_contains "$response" "501" "percent-encoded SMTP envelope injection is rejected"
  unset CURRENT_TEST
}

build_images() {
  log "Packaging Maven modules"
  run_root_step "Maven package" mvn --batch-mode package -DskipTests

  log "Building local Docker images"
  run_root_step "Docker image build: smtp-proxy" env DOCKER_BUILDKIT=1 docker build -f smtp-proxy/Dockerfile -t smtp-proxy:local .
  run_root_step "Docker image build: management-api" env DOCKER_BUILDKIT=1 docker build -f management-api/Dockerfile -t management-api:local .
  run_root_step "Docker image build: quarantine-service" env DOCKER_BUILDKIT=1 docker build -f quarantine-service/Dockerfile -t quarantine-service:local .
  run_root_step "Docker image build: ai-gateway" env DOCKER_BUILDKIT=1 docker build -f ai-gateway/Dockerfile -t ai-gateway:local .
}

bootstrap_stack() {
  log "Starting kind stack (RESET_DBS=1 wipes any stale Flyway history from a prior run)"
  run_root_step "kind stack bootstrap" env RESET_DBS=1 ./deploy/kind/bootstrap.sh up
  [[ -s "$CURL_CA_BUNDLE" ]] || fail "bootstrap wrote no internal CA certificate at ${CURL_CA_BUNDLE}"
}

start_port_forwards() {
  log "Starting local port-forwards"
  start_port_forward "$SMTP_PORT" smtp-proxy 2525
  start_port_forward "$METRICS_PORT" smtp-proxy 8080
  start_port_forward "$MGMT_PORT" management-api 8080
  start_port_forward "$QUARANTINE_PORT" quarantine-service 8081
  start_port_forward "$MAILHOG_PORT" mailhog 8025
  start_port_forward "$AI_PORT" ai-gateway 8443

  wait_for_tcp "$SMTP_PORT" "smtp-proxy"
  wait_for_http "${METRICS_URL}/actuator/health" "smtp-proxy metrics"
  wait_for_http "${MGMT_URL}/actuator/health/readiness" "management-api"
  wait_for_http "${QUARANTINE_URL}/actuator/health/readiness" "quarantine-service"
  wait_for_http "${MAILHOG_URL}/api/v2/messages" "mailhog"
  wait_for_http "${AI_URL}/actuator/health/readiness" "ai-gateway"
}

provision_test_tenants() {
  log "Provisioning test tenants"
  http_status -X DELETE -H "X-API-Key: ${QUARANTINE_KEY}" "${QUARANTINE_URL}/admin/v1/tenants/${CUSTOMER_ID}" >/dev/null || true
  http_status -X DELETE -H "X-API-Key: ${QUARANTINE_KEY}" "${QUARANTINE_URL}/admin/v1/tenants/${ALT_CUSTOMER_ID}" >/dev/null || true
  assert_status "201" "$(http_status -X POST -H "X-API-Key: ${QUARANTINE_KEY}" "${QUARANTINE_URL}/admin/v1/tenants/${CUSTOMER_ID}")" \
    "quarantine tenant provisioning"
  assert_status "201" "$(http_status -X POST -H "X-API-Key: ${QUARANTINE_KEY}" "${QUARANTINE_URL}/admin/v1/tenants/${ALT_CUSTOMER_ID}")" \
    "alternate quarantine tenant provisioning"
}

test_management_api_security_and_policy() {
  log "Testing management API auth, tenant validation, and policy lifecycle"
  assert_auth_failure_status "$(http_status "${MGMT_URL}/api/v1/customers")" "management API rejects missing API key"
  assert_auth_failure_status "$(http_status -H 'X-API-Key: wrong-key' "${MGMT_URL}/api/v1/customers")" "management API rejects wrong API key"

  local customer_body='{"displayName":"E2E Customer","contactEmail":"ops@example.com"}'
  assert_status_in "$(http_status -X PUT -H "X-API-Key: ${MGMT_KEY}" -H 'Content-Type: application/json' \
    --data "$customer_body" "${MGMT_URL}/api/v1/customers/${MGMT_CUSTOMER_ID}")" "valid customer upsert" "200" "201"
  assert_status "400" "$(http_status -X PUT -H "X-API-Key: ${MGMT_KEY}" -H 'Content-Type: application/json' \
    --data "$customer_body" "${MGMT_URL}/api/v1/customers/Bad-ID")" "invalid customer ID rejected"
  http_status -X DELETE -H "X-API-Key: ${MGMT_KEY}" "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}" >/dev/null || true

  local policy_v1="${WORK_DIR}/policy-v1.yaml"
  local policy_v2="${WORK_DIR}/policy-v2.yaml"
  cat >"$policy_v1" <<YAML
customerId: ${MGMT_CUSTOMER_ID}
version: 1
rules:
  - name: block-malware
    condition: MALWARE_FOUND
    action: REJECT
YAML
  cp "$policy_v1" "$policy_v2"
  printf '\n# e2e update\n' >>"$policy_v2"

  local headers_v1="${WORK_DIR}/policy-v1.headers"
  assert_status "200" "$(http_status -X PUT -D "$headers_v1" -H "X-API-Key: ${MGMT_KEY}" -H 'Content-Type: application/yaml' \
    --data-binary "@${policy_v1}" "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}")" "policy create"
  assert_contains "$(tr -d '\r' <"$headers_v1")" "X-Policy-Version: 1" "policy create version header"

  local etag
  etag="$(curl -fsS -D - -o "${WORK_DIR}/policy-body.yaml" -H "X-API-Key: ${MGMT_KEY}" \
    "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}" | awk 'BEGIN{IGNORECASE=1} /^ETag:/ {gsub("\r",""); print $2; exit}')"
  if cmp -s "$policy_v1" "${WORK_DIR}/policy-body.yaml"; then
    record_test_result "PASS" "policy body round trip" "Downloaded policy body matched uploaded YAML."
  else
    fail_test "policy body round trip" "Downloaded policy body did not match uploaded YAML."
  fi
  assert_status "304" "$(http_status -H "X-API-Key: ${MGMT_KEY}" -H "If-None-Match: ${etag}" \
    "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}")" "policy conditional GET"

  local headers_v2="${WORK_DIR}/policy-v2.headers"
  assert_status "200" "$(http_status -X PUT -D "$headers_v2" -H "X-API-Key: ${MGMT_KEY}" -H 'Content-Type: application/yaml' \
    --data-binary "@${policy_v2}" "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}")" "policy update"
  assert_contains "$(tr -d '\r' <"$headers_v2")" "X-Policy-Version: 2" "policy update version header"
  assert_eq "2" "$(curl -fsS -H "X-API-Key: ${MGMT_KEY}" "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}/versions" | jq '.page.totalElements')" \
    "policy version history length"
  assert_status "204" "$(http_status -X DELETE -H "X-API-Key: ${MGMT_KEY}" "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}")" \
    "policy delete"
  assert_status "404" "$(http_status -H "X-API-Key: ${MGMT_KEY}" "${MGMT_URL}/api/v1/policies/${MGMT_CUSTOMER_ID}")" \
    "deleted policy is not found"
}

test_smtp_and_quarantine_security_flows() {
  log "Testing SMTP malware, PII, quarantine, release, delete, and tenant isolation"
  delete_mailhog_messages
  wait_for_quarantine_total "$CUSTOMER_ID" "0"

  local clean_subject="E2E clean $(date +%s)"
  send_mail_expect_success "clean SMTP message accepted" "clean@example.com" "sender@example.com" "$clean_subject" "This message should relay cleanly."
  wait_for_mailhog_subject_count "$clean_subject" "1"

  local malware_output
  malware_output="$(send_mail_capture "virus@example.com" "sender@example.com" "E2E malware" \
    'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')" || true
  assert_contains "$malware_output" "550 Malware detected" "EICAR message rejected"

  local before_quarantine
  before_quarantine="$(quarantine_total "$CUSTOMER_ID")"
  local pii_subject="E2E credit card $(date +%s)"
  send_mail_expect_success "credit-card SMTP message accepted for scanning" "pii@example.com" "sender@example.com" "$pii_subject" "Please process card 4111 1111 1111 1111 exp 12/28."
  wait_for_quarantine_total "$CUSTOMER_ID" "$((before_quarantine + 1))"
  assert_eq "0" "$(mailhog_subject_count "$pii_subject")" "credit-card PII is not delivered before release"

  before_quarantine="$(quarantine_total "$CUSTOMER_ID")"
  local ssn_subject="E2E ssn $(date +%s)"
  send_mail_expect_success "SSN SMTP message accepted for scanning" "ssn@example.com" "sender@example.com" "$ssn_subject" "Employee SSN 123-45-6789 requires review."
  wait_for_quarantine_total "$CUSTOMER_ID" "$((before_quarantine + 1))"
  assert_eq "0" "$(mailhog_subject_count "$ssn_subject")" "SSN PII is not delivered before release"

  assert_eq "0" "$(quarantine_total "$ALT_CUSTOMER_ID")" "alternate tenant cannot see quarantined messages"
  assert_auth_failure_status "$(http_status "${QUARANTINE_URL}/api/v1/quarantine/${CUSTOMER_ID}")" "quarantine API rejects missing API key"
  assert_auth_failure_status "$(http_status -H 'X-API-Key: wrong-key' "${QUARANTINE_URL}/api/v1/quarantine/${CUSTOMER_ID}")" "quarantine API rejects wrong API key"
  assert_status "400" "$(http_status -H "X-API-Key: ${QUARANTINE_KEY}" "${QUARANTINE_URL}/api/v1/quarantine/Bad-ID")" \
    "quarantine API rejects invalid customer ID"

  local release_id
  release_id="$(latest_quarantine_id "$CUSTOMER_ID")"
  if [[ "$release_id" != "null" && -n "$release_id" ]]; then
    record_test_result "PASS" "latest quarantine ID lookup" "Found quarantined message ID ${release_id}."
  else
    fail_test "latest quarantine ID lookup" "Expected a quarantined message ID."
  fi
  assert_status "200" "$(http_status -X POST -H "X-API-Key: ${QUARANTINE_KEY}" \
    "${QUARANTINE_URL}/api/v1/quarantine/${CUSTOMER_ID}/${release_id}/release")" "quarantine release"
  wait_for_mailhog_subject_count "$ssn_subject" "1"
  assert_status "409" "$(http_status -X POST -H "X-API-Key: ${QUARANTINE_KEY}" \
    "${QUARANTINE_URL}/api/v1/quarantine/${CUSTOMER_ID}/${release_id}/release")" "duplicate quarantine release conflicts"
  assert_status "204" "$(http_status -X DELETE -H "X-API-Key: ${QUARANTINE_KEY}" \
    "${QUARANTINE_URL}/api/v1/quarantine/${CUSTOMER_ID}/${release_id}")" "quarantine delete"
  assert_status "404" "$(http_status -H "X-API-Key: ${QUARANTINE_KEY}" \
    "${QUARANTINE_URL}/api/v1/quarantine/${ALT_CUSTOMER_ID}/${release_id}")" "cross-tenant quarantine item lookup hidden"
  assert_status "404" "$(http_status -H "X-API-Key: ${QUARANTINE_KEY}" \
    "${QUARANTINE_URL}/api/v1/quarantine/${CUSTOMER_ID}/00000000-0000-0000-0000-000000000000")" "unknown quarantine item returns 404"

  test_smtp_envelope_injection_is_rejected
}

# Phase 10a: the ai-gateway trusts a tenant key only when management-api does. kind has no
# provider key, so a request that passes the key check ends in 503 UNCONFIGURED, never 200.
test_ai_gateway_tenant_auth() {
  log "Testing ai-gateway tenant key checks"
  local key body
  key="$(curl -fsS -X POST -H "X-API-Key: ${MGMT_KEY}" -H 'Content-Type: application/json' \
    --data '{"description":"e2e ai-gateway"}' "${MGMT_URL}/admin/v1/tenants/${MGMT_CUSTOMER_ID}/api-keys" | jq -r .key)"
  [[ "$key" == smpk_* ]] || fail "could not issue a tenant key for ${MGMT_CUSTOMER_ID}"
  body="$(jq -nc --arg m "$(printf 'From: a@b.test\r\nSubject: hi\r\n\r\nhello\r\n' | base64 -w0)" \
    '{direction:"INBOUND",checks:["BEC_PAYMENT_FRAUD"],rawMessage:$m}')"
  ai() { http_status -X POST -H 'Content-Type: application/json' "$@" --data "$body" "${AI_URL}/v1/inspect"; }

  assert_status "204" "$(http_status -H "X-API-Key: ${key}" "${MGMT_URL}/api/v1/customers/${MGMT_CUSTOMER_ID}/key-check")" \
    "management-api key-check accepts the tenant's own key"
  assert_auth_failure_status "$(http_status -H "X-API-Key: ${key}" "${MGMT_URL}/api/v1/customers/${CUSTOMER_ID}/key-check")" \
    "management-api key-check refuses the key for another tenant"
  assert_auth_failure_status "$(http_status -H "X-API-Key: ${MGMT_KEY}" "${MGMT_URL}/api/v1/customers/${MGMT_CUSTOMER_ID}/key-check")" \
    "management-api key-check refuses the operator key"
  assert_status "401" "$(ai)" "ai-gateway rejects a request without a key"
  assert_status "401" "$(ai -H "X-Customer-Id: ${MGMT_CUSTOMER_ID}" -H 'X-API-Key: smpk_wrong')" \
    "ai-gateway rejects a wrong tenant key"
  assert_status "401" "$(ai -H "X-Customer-Id: ${CUSTOMER_ID}" -H "X-API-Key: ${key}")" \
    "ai-gateway rejects a tenant key presented for another tenant"
  assert_status "401" "$(ai -H "X-Customer-Id: ${MGMT_CUSTOMER_ID}" -H "X-API-Key: ${MGMT_KEY}")" \
    "ai-gateway rejects the operator key"
  assert_status "503" "$(ai -H "X-Customer-Id: ${MGMT_CUSTOMER_ID}" -H "X-API-Key: ${key}")" \
    "ai-gateway passes a valid tenant key and fails closed without a provider key (UNCONFIGURED)"
  # UNCONFIGURED comes after redaction, so it also proves the gateway reached Presidio over TLS
  # (10b); a Presidio failure would answer REDACTION_UNAVAILABLE instead.
  assert_contains "$(curl -sS -X POST -H 'Content-Type: application/json' -H "X-Customer-Id: ${MGMT_CUSTOMER_ID}" \
    -H "X-API-Key: ${key}" --data "$body" "${AI_URL}/v1/inspect")" '"UNCONFIGURED"' \
    "ai-gateway redacts through Presidio before the provider call"
}

test_metrics_and_health() {
  log "Testing health and metrics"
  assert_contains "$(curl -fsS "${METRICS_URL}/actuator/health")" "UP" "smtp-proxy health"
  assert_contains "$(curl -fsS "${MGMT_URL}/actuator/health/readiness")" "UP" "management-api readiness"
  assert_contains "$(curl -fsS "${QUARANTINE_URL}/actuator/health/readiness")" "UP" "quarantine-service readiness"

  local metrics
  metrics="$(curl -fsS "${METRICS_URL}/actuator/prometheus")"
  assert_contains "$metrics" "smtp_messages_received_total" "received metric present"
  assert_contains "$metrics" "smtp_messages_rejected_total" "rejected metric present"
  assert_contains "$metrics" "smtp_messages_quarantined_total" "quarantined metric present"
  assert_contains "$metrics" "smtp_messages_accepted_total" "accepted metric present"
}

clamav_ready_replicas() {
  kubectl -n "$NS" get deploy/clamav -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true
}

smtp_reply_code() {
  # The server's reply to the end of DATA: the first reply line after the client's lone "."
  # (swaks marks server lines "<-", "<~" or "<**"). Empty when there is none; never fails.
  printf '%s\n' "$1" | awk '
    /^ *[-~*]+> \.$/ { after_dot = 1; next }
    after_dot && match($0, /^ *<(-|~|\*\*) +[0-9][0-9][0-9]/) {
      print substr($0, RSTART + RLENGTH - 3, 3); exit
    }' || true
}

# Fail-closed scanning (#53): while ClamAV is down or still loading its signature database, mail
# is deferred with 451 and never relayed; a retry after ClamAV is Ready is delivered once.
test_scanner_outage_defers_until_clamav_ready() {
  log "Testing scanner outage: mail is deferred until ClamAV has loaded"
  local subject
  subject="E2E scanner outage $(date +%s)"
  local body="Sent while ClamAV is unavailable; must be deferred, not relayed."

  CLAMAV_SCALED_DOWN=1
  kubectl -n "$NS" scale deploy/clamav --replicas=0 >/dev/null
  kubectl -n "$NS" wait --for=delete pod -l app=clamav --timeout=180s >/dev/null 2>&1 || true
  record_test_result "PASS" "ClamAV scaled down" "deploy/clamav has no pods."

  local output code
  output="$(send_mail_capture "outage@example.com" "sender@example.com" "$subject" "$body")" || true
  code="$(smtp_reply_code "$output")"
  assert_eq "451" "$code" "message deferred (451) while ClamAV is down"
  assert_contains "$output" "4.7.0 Message could not be scanned" "deferral text names the scan failure"
  sleep 3
  assert_eq "0" "$(mailhog_subject_count "$subject")" "deferred message not relayed while ClamAV is down"
  assert_contains "$(curl -fsS "${METRICS_URL}/actuator/prometheus")" 'reason="scan_failed"' \
    "scan_failed deferral counted in smtp_messages_deferred_total"

  # Bring ClamAV back and retry like a sending MTA until the message is accepted.
  kubectl -n "$NS" scale deploy/clamav --replicas=1 >/dev/null
  CLAMAV_SCALED_DOWN=0
  local scale_up_at=$SECONDS deadline=$((SECONDS + 900)) attempts=0 deferred_while_loading=0 ready
  while :; do
    (( SECONDS < deadline )) || fail_test "message delivered once ClamAV is ready" \
      "Still not accepted ${attempts} retries / $((SECONDS - scale_up_at))s after scaling ClamAV up; last reply ${code:-none}."
    ready="$(clamav_ready_replicas)"
    output="$(send_mail_capture "outage@example.com" "sender@example.com" "$subject" "$body")" || true
    code="$(smtp_reply_code "$output")"
    attempts=$((attempts + 1))
    log "  retry ${attempts} at +$((SECONDS - scale_up_at))s: reply ${code:-none}, clamav ready=${ready:-0}"
    if [[ "$code" == "250" ]]; then
      break
    elif [[ "$code" == "451" ]]; then
      [[ "${ready:-0}" == "1" ]] || deferred_while_loading=$((deferred_while_loading + 1))
      assert_eq "0" "$(mailhog_subject_count "$subject")" "retry ${attempts} deferred, nothing relayed"
    else
      fail_test "retry ${attempts} during ClamAV start" "Unexpected reply ${code:-none}: ${output: -400}"
    fi
    sleep 15
  done

  if (( deferred_while_loading > 0 )); then
    record_test_result "PASS" "deferred while ClamAV was loading" \
      "${deferred_while_loading} retries got 451 before ClamAV was Ready."
  else
    fail_test "deferred while ClamAV was loading" "No retry was deferred while ClamAV was starting."
  fi
  assert_eq "1" "$(clamav_ready_replicas)" "ClamAV Ready when the message was accepted"
  record_test_result "PASS" "message accepted after ClamAV loaded" \
    "Accepted on retry ${attempts}, $((SECONDS - scale_up_at))s after scaling ClamAV up."
  wait_for_mailhog_subject_count "$subject" "1"
}

main() {
  require_tool mvn
  require_tool docker
  require_tool kind
  require_tool kubectl
  require_tool jq
  require_tool curl
  require_tool swaks
  require_tool timeout

  build_images
  bootstrap_stack
  start_port_forwards
  provision_test_tenants
  test_management_api_security_and_policy
  test_smtp_and_quarantine_security_flows
  test_ai_gateway_tenant_auth
  test_metrics_and_health
  test_scanner_outage_defers_until_clamav_ready

  log "All E2E security checks passed"
}

main "$@"
