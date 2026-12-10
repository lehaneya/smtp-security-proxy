#!/usr/bin/env bash
# Stop the local stacks so you can switch between them. They share localhost ports
# (2525, 2587, 8026, 8027, ...), so only one can run at a time. Data is always kept.
#
#   ./dev-setup/stop-local-stacks.sh          stop both
#   ./dev-setup/stop-local-stacks.sh dev      stop dev-setup (./dev-setup/dev.sh up)
#   ./dev-setup/stop-local-stacks.sh local    stop deploy/local: its Mailpit/scanner containers
#                                             and the proxy jar started by ./deploy/local/run.sh proxy
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
# shellcheck source=stacks.sh
source "$HERE/stacks.sh"

stop_dev() {
  if dev_stack_running; then
    docker compose -f "$HERE/compose.yaml" down
    echo "dev-setup: stopped"
  else
    echo "dev-setup: nothing running"
  fi
}

stop_local() {
  local stopped=0 pids pid i
  if local_stack_running; then
    "$ROOT/deploy/local/run.sh" down
    stopped=1
  fi
  pids="$(local_proxy_pids)"
  if [[ -n "$pids" ]]; then
    # shellcheck disable=SC2086
    kill $pids 2>/dev/null || true
    for ((i = 0; i < 20; i++)); do
      [[ -z "$(local_proxy_pids)" ]] && break
      sleep 0.5
    done
    for pid in $(local_proxy_pids); do kill -9 "$pid" 2>/dev/null || true; done
    echo "deploy/local: proxy jar stopped (pid $(tr '\n' ' ' <<<"$pids" | sed 's/ $//'))"
    stopped=1
  fi
  if ((stopped)); then echo "deploy/local: stopped"; else echo "deploy/local: nothing running"; fi
}

case "${1:-all}" in
  dev)   stop_dev ;;
  local) stop_local ;;
  all)   stop_dev; stop_local ;;
  *)     sed -n '2,8p' "$0"; exit 1 ;;
esac
