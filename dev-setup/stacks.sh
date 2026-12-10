# shellcheck shell=bash
# Sourced by dev-setup/dev.sh, dev-setup/stop-local-stacks.sh and deploy/local/run.sh:
# is either local stack running? Needs ROOT set to the repo root.

# Compose project names, from the "name:" in each compose file.
DEV_PROJECT=smtp-proxy-dev
LOCAL_PROJECT=smtp-proxy-local

project_running() { [[ -n "$(docker compose -p "$1" ps -q 2>/dev/null)" ]]; }

dev_stack_running()   { project_running "$DEV_PROJECT"; }
local_stack_running() { project_running "$LOCAL_PROJECT"; }

# PIDs of this repo's proxy jar run on the host by deploy/local/run.sh proxy (not other java).
local_proxy_pids() { pgrep -f -- "-jar $ROOT/smtp-proxy/target/smtp-proxy-" || true; }
