#!/usr/bin/env bash
# Local dev mail stack for smtp-proxy.
#
#   ./deploy/local/run.sh up [--scanners]   start Mailpit inbound/outbound (+ ClamAV, Presidio)
#   ./deploy/local/run.sh proxy [--scanners] run the proxy jar in the foreground against them
#   ./deploy/local/run.sh test               send one inbound + one outbound message and check delivery
#   ./deploy/local/run.sh clear              empty both Mailpit inboxes
#   ./deploy/local/run.sh down [-v]          stop everything (-v also drops the ClamAV signature volume)
#
# Only one of this stack and dev-setup can run at a time (same ports); up and proxy refuse while
# dev-setup is running. ./dev-setup/stop-local-stacks.sh stops either.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
COMPOSE=(docker compose -f "$HERE/compose.yaml")
JAR="$ROOT/smtp-proxy/target/smtp-proxy-1.0.0-SNAPSHOT.jar"
# shellcheck source=../../dev-setup/stacks.sh
source "$ROOT/dev-setup/stacks.sh"
IN_API=http://localhost:8026/api/v1
OUT_API=http://localhost:8027/api/v1

refuse_if_dev_running() {
  if dev_stack_running; then
    echo "dev-setup is running and uses the same ports; stop it with: ./dev-setup/stop-local-stacks.sh dev" >&2
    exit 1
  fi
}

profile_args() { [[ "${1:-}" == "--scanners" ]] && echo "--profile scanners" || true; }

cmd_up() {
  refuse_if_dev_running
  # shellcheck disable=SC2046
  "${COMPOSE[@]}" $(profile_args "${1:-}") up -d
  echo
  echo "Inbound  MTA : smtp localhost:2526   UI http://localhost:8026"
  echo "Outbound MTA : smtp localhost:2527   UI http://localhost:8027"
  [[ "${1:-}" == "--scanners" ]] && echo "ClamAV :3310 (first start downloads signatures, ~1-3 min)   Presidio http://localhost:5002"
  return 0
}

cmd_down() { "${COMPOSE[@]}" --profile scanners down "$@"; }

cmd_proxy() {
  refuse_if_dev_running
  [[ -f "$JAR" ]] || { echo "Missing $JAR — run: mvn -pl smtp-proxy -am package -DskipTests" >&2; exit 1; }
  cd "$ROOT"
  [[ "${1:-}" == "--scanners" ]] && export SMTP_POLICY_FILE=deploy/local/policy-scanners.yaml
  # shellcheck source=dev.env
  source "$HERE/dev.env"
  exec java -jar "$JAR"
}

cmd_clear() {
  curl -fsS -X DELETE "$IN_API/messages" >/dev/null
  curl -fsS -X DELETE "$OUT_API/messages" >/dev/null
  echo "Both inboxes cleared"
}

count() { curl -fsS "$1/messages" | jq -r '.messages_count'; }

has_subject() { # api subject
  curl -fsS "$1/search?query=$(jq -rn --arg q "subject:\"$2\"" '$q|@uri')" | jq -e '.messages_count > 0' >/dev/null
}

cmd_test() {
  local tag fail=0
  tag="$(date +%s)"

  echo "== inbound: :2525 → mail-inbound"
  swaks --server localhost:2525 --helo sender.test \
        --from alice@external.test --to bob@customer.test \
        --header "Subject: inbound-$tag" --body "hello from outside" --hide-all
  echo "== outbound: :2587 (AUTH dev/devpass) → mail-outbound"
  swaks --server localhost:2587 --helo laptop.customer.test -a PLAIN -au dev -ap devpass \
        --from bob@customer.test --to carol@external.test \
        --header "Subject: outbound-$tag" --body "hello from inside" --hide-all
  echo "== outbound without AUTH should be refused"
  if swaks --server localhost:2587 --from bob@customer.test --to carol@external.test \
           --header "Subject: noauth-$tag" --hide-all 2>/dev/null; then
    echo "FAIL: unauthenticated submission was accepted"; fail=1
  else
    echo "ok: refused"
  fi

  echo "== inbound with an executable attachment should be rejected (550)"
  local exe; exe="$(mktemp --suffix=.exe)"
  printf 'MZ' > "$exe"; head -c 58 /dev/zero >> "$exe"; printf '\x40\0\0\0PE\0\0' >> "$exe"
  local out  # swaks exits non-zero on a 5xx, so capture before grepping (pipefail)
  out="$(swaks --server localhost:2525 --helo sender.test --from alice@external.test --to bob@customer.test \
               --header "Subject: exe-$tag" --attach-type application/octet-stream --attach @"$exe" 2>&1 || true)"
  if grep -q '^<\*\* *550' <<<"$out"; then
    echo "ok: rejected"
  else
    echo "FAIL: executable attachment was not rejected"; fail=1
  fi
  rm -f "$exe"

  sleep 1
  check() { if $1; then echo "ok:   $2"; else echo "FAIL: $2"; fail=1; fi; }
  check "has_subject $IN_API inbound-$tag"         "inbound message in mail-inbound"
  check "has_subject $OUT_API outbound-$tag"       "outbound message in mail-outbound"
  check "eval ! has_subject $OUT_API inbound-$tag" "inbound message NOT in mail-outbound"
  check "eval ! has_subject $IN_API outbound-$tag" "outbound message NOT in mail-inbound"
  check "eval ! has_subject $IN_API exe-$tag"      "executable message NOT in mail-inbound"
  echo "inboxes: inbound=$(count $IN_API) outbound=$(count $OUT_API)"
  return $fail
}

case "${1:-}" in
  up)    shift; cmd_up "$@" ;;
  down)  shift; cmd_down "$@" ;;
  proxy) shift; cmd_proxy "$@" ;;
  test)  cmd_test ;;
  clear) cmd_clear ;;
  *) sed -n '2,11p' "$0"; exit 1 ;;
esac
