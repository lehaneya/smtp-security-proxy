#!/usr/bin/env bash
# tenant-provisioner (Phase 9b). Runs as a one-shot Kubernetes Job started by management-api:
#
#   provision.sh up     create or update one customer's smtp-proxy
#   provision.sh down   remove it again
#
# Every step is idempotent, so a failed run is retried by running it again (management-api
# does that when the operator repeats PUT/DELETE .../deployment). The last line written to
# /dev/termination-log is what the API shows as the deployment's message.
#
# Per-request env (set by management-api on the Job):
#   PROVISIONING_TARGET  lean | eks
#   CUSTOMER_ID CUSTOMER_SLUG MAIL_HOSTNAME RELAY_HOST RELAY_PORT SMTP_PORT SUBMISSION_PORT
#   MANAGEMENT_API_URL   how this Job reaches management-api
#   PROVISIONER_KEY      may only issue tenant keys (from a Secret)
# Target settings (ConfigMap tenant-provisioner-config, envFrom):
#   common  IMAGE_REGISTRY IMAGE_TAG TLS_ENABLED
#   lean    NAMESPACE
#   eks     AWS_REGION CLUSTER_NAME SHARED_NLB_NAME PLATFORM_NAMESPACE SCAN_NAMESPACE
#           QUARANTINE_KEY_SECRET [QUARANTINE_KEY_SECRET_KEY=api-key] [TENANT_NAMESPACE_PREFIX=smtp-]
#           [POLICY_API_BASE=$MANAGEMENT_API_URL] [TLS_ISSUER=letsencrypt-prod]
set -Eeuo pipefail

ACTION="${1:-}"
HERE="${PROVISIONER_HOME:-/opt/provisioner}"
TERMINATION_LOG="${TERMINATION_LOG:-/dev/termination-log}"
LOG="${PROVISIONER_LOG:-/tmp/provision.log}"
STEP="start"

exec > >(tee -a "$LOG") 2>&1

log() { printf '[provisioner] %s\n' "$*"; }
die() { printf '[provisioner] ERROR: %s\n' "$*" >&2; report "failed during ${STEP}: $*"; exit 1; }

# The API keeps at most 2000 characters; the kubelet keeps 4096 bytes.
report() {
  if [[ -w "$TERMINATION_LOG" || ! -e "$TERMINATION_LOG" && -w "$(dirname "$TERMINATION_LOG")" ]]; then
    printf '%s' "${1:0:1900}" >"$TERMINATION_LOG"
  fi
}
on_error() {
  local code=$?
  # The first failure (often inside a $(...)) has already said what went wrong.
  [[ -s "$TERMINATION_LOG" ]] && exit "$code"
  report "failed during ${STEP} (exit ${code}): $(tail -n 8 "$LOG" | tr '\n' ' ' | tr -s ' ')"
  exit "$code"
}
trap on_error ERR

step() { STEP="$1"; log "$1"; }

require() {
  local v
  for v in "$@"; do [[ -n "${!v:-}" ]] || die "missing env ${v}"; done
}

validate() {
  require PROVISIONING_TARGET CUSTOMER_ID CUSTOMER_SLUG MAIL_HOSTNAME RELAY_HOST RELAY_PORT \
          SMTP_PORT SUBMISSION_PORT MANAGEMENT_API_URL PROVISIONER_KEY IMAGE_REGISTRY IMAGE_TAG
  # management-api validated these already; check again so this script never trusts its input.
  [[ "$CUSTOMER_ID" =~ ^[a-z][a-z0-9_]{1,62}$ ]] || die "bad CUSTOMER_ID"
  [[ "$CUSTOMER_SLUG" == "${CUSTOMER_ID//_/-}" ]] || die "CUSTOMER_SLUG does not match CUSTOMER_ID"
  [[ "$MAIL_HOSTNAME" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || die "bad MAIL_HOSTNAME"
  [[ "$RELAY_HOST" =~ ^[a-z0-9.-]{1,253}$ ]] || die "bad RELAY_HOST"
  local p
  for p in RELAY_PORT SMTP_PORT SUBMISSION_PORT; do
    [[ "${!p}" =~ ^[0-9]{1,5}$ ]] && (( ${!p} >= 1 && ${!p} <= 65535 )) || die "bad ${p}"
  done
  : "${TLS_ENABLED:=true}"
  RELEASE="smtp-proxy-${CUSTOMER_SLUG}"
}

# Issues the tenant's read-only management-api key for its proxy and stores it, once. An
# existing Secret is kept so reruns don't pile up keys; `down` deletes it, and the API revokes
# the tenant's keys when the customer is deleted.
# An https MANAGEMENT_API_URL is served with the internal CA's certificate (Phase 12, #76):
# read the CA's public certificate from the ConfigMap the deploy script publishes.
mgmt_tls_args() {
  [[ "$MANAGEMENT_API_URL" == https://* ]] || return 0
  local ns="${INTERNAL_CA_NAMESPACE:-${NAMESPACE:-${PLATFORM_NAMESPACE:-}}}"
  kubectl -n "$ns" get configmap internal-ca-bundle -o jsonpath='{.data.ca\.crt}' >/tmp/internal-ca.crt \
    || die "cannot read ConfigMap ${ns}/internal-ca-bundle for ${MANAGEMENT_API_URL}"
  printf '%s\n' --cacert /tmp/internal-ca.crt
}

ensure_policy_key() {
  local ns="$1" secret="$2" key tls=()
  if kubectl -n "$ns" get secret "$secret" >/dev/null 2>&1; then
    log "policy key Secret ${ns}/${secret} exists, keeping it"
    return
  fi
  step "issue tenant API key"
  mapfile -t tls < <(mgmt_tls_args)
  # Header from a file descriptor, so the key never appears in the process list.
  key="$(curl -fsS "${tls[@]}" --retry 5 --retry-connrefused --max-time 20 -X POST \
           -H @<(printf 'X-API-Key: %s\n' "$PROVISIONER_KEY") \
           -H 'Content-Type: application/json' \
           --data "{\"description\":\"${RELEASE}\"}" \
           "${MANAGEMENT_API_URL}/admin/v1/tenants/${CUSTOMER_ID}/api-keys" | jq -r '.key')"
  [[ -n "$key" && "$key" != "null" ]] || die "management-api issued no key"
  kubectl -n "$ns" create secret generic "$secret" --from-file=api-key=<(printf '%s' "$key") >/dev/null
  log "stored ${ns}/${secret}"
}

helm_installed() { helm status -n "$1" "$RELEASE" >/dev/null 2>&1; }

#--------------------------------------------------------------------
# lean: k3s on one EC2 instance, every tenant in ${NAMESPACE}, host ports via ServiceLB
#--------------------------------------------------------------------

lean_up() {
  require NAMESPACE
  local key_secret="${RELEASE}-policy-api-key"
  ensure_policy_key "$NAMESPACE" "$key_secret"

  step "render default policy"
  # Only the file fallback; the proxy reads its live policy from management-api.
  # shellcheck disable=SC2016  # literal name for envsubst's allow-list
  CUSTOMER_ID="$CUSTOMER_ID" envsubst '${CUSTOMER_ID}' <"${HERE}/policy-default.yaml" >/tmp/policy.yaml

  step "helm upgrade --install ${RELEASE}"
  helm upgrade --install "$RELEASE" "${HERE}/chart" \
    --namespace "$NAMESPACE" \
    -f "${HERE}/values-lean.yaml" \
    --set-string customerId="$CUSTOMER_ID" \
    --set-string hostname="$MAIL_HOSTNAME" \
    --set-string image.repository="${IMAGE_REGISTRY}/smtp-proxy" \
    --set-string image.tag="$IMAGE_TAG" \
    --set-string smtp.relay.host="$RELAY_HOST" \
    --set smtp.relay.port="$RELAY_PORT" \
    --set service.smtpPort="$SMTP_PORT" \
    --set service.submissionPort="$SUBMISSION_PORT" \
    --set tls.enabled="$TLS_ENABLED" \
    --set-file smtp.policy.inline=/tmp/policy.yaml \
    --set-string smtp.policy.apiUrl="${MANAGEMENT_API_URL}/api/v1/policies/${CUSTOMER_ID}" \
    --set-string smtp.policy.apiKeySecretName="$key_secret" \
    --wait --timeout 10m

  report "${RELEASE} ready: ${MAIL_HOSTNAME} smtp :${SMTP_PORT}, submission :${SUBMISSION_PORT} (lean host ports; open them in the security group if not 25/587)"
}

lean_down() {
  require NAMESPACE
  if helm_installed "$NAMESPACE"; then
    step "helm uninstall ${RELEASE}"
    helm uninstall -n "$NAMESPACE" "$RELEASE" --wait --timeout 5m
  fi
  step "delete tenant Secrets"
  kubectl -n "$NAMESPACE" delete secret "${RELEASE}-policy-api-key" "${RELEASE}-tls" --ignore-not-found
  report "${RELEASE} removed"
}

#--------------------------------------------------------------------
# eks: namespace per tenant, shared NLB with one listener per port
#--------------------------------------------------------------------

awsr() { aws --region "$AWS_REGION" "$@"; }

eks_settings() {
  require AWS_REGION CLUSTER_NAME SHARED_NLB_NAME PLATFORM_NAMESPACE SCAN_NAMESPACE QUARANTINE_KEY_SECRET
  : "${QUARANTINE_KEY_SECRET_KEY:=api-key}"
  : "${TENANT_NAMESPACE_PREFIX:=smtp-}"
  : "${POLICY_API_BASE:=$MANAGEMENT_API_URL}"
  : "${TLS_ISSUER:=letsencrypt-prod}"
  TENANT_NS="${TENANT_NAMESPACE_PREFIX}${CUSTOMER_SLUG}"
  (( ${#TENANT_NS} <= 63 )) || die "namespace ${TENANT_NS} is longer than 63 characters"
}

nlb_arn() {
  awsr elbv2 describe-load-balancers --names "$SHARED_NLB_NAME" \
    --query 'LoadBalancers[0].LoadBalancerArn' --output text
}

# Target groups are named by NLB port (unique per tenant, and short: names are capped at 32
# characters) and tagged with the customer, so one tenant can never adopt another's.
tg_name() { echo "spx-${1}"; }

tg_arn() {
  awsr elbv2 describe-target-groups --names "$(tg_name "$1")" \
    --query 'TargetGroups[0].TargetGroupArn' --output text 2>/dev/null || true
}

tg_owner() {
  awsr elbv2 describe-tags --resource-arns "$1" \
    --query "TagDescriptions[0].Tags[?Key=='smtp-proxy/customer'].Value | [0]" --output text
}

ensure_tg() {
  local nlb_port="$1" container_port="$2" vpc_id="$3" arn owner
  arn="$(tg_arn "$nlb_port")"
  if [[ -z "$arn" || "$arn" == "None" ]]; then
    log "creating target group $(tg_name "$nlb_port") → :${container_port}" >&2
    arn="$(awsr elbv2 create-target-group --name "$(tg_name "$nlb_port")" \
             --protocol TCP --port "$container_port" --vpc-id "$vpc_id" --target-type ip \
             --health-check-protocol TCP --health-check-port traffic-port \
             --tags "Key=smtp-proxy/customer,Value=${CUSTOMER_ID}" "Key=project,Value=smtp-mail-proxy" \
             --query 'TargetGroups[0].TargetGroupArn' --output text)"
  else
    owner="$(tg_owner "$arn")"
    [[ "$owner" == "$CUSTOMER_ID" ]] || die "target group $(tg_name "$nlb_port") belongs to '${owner}', not ${CUSTOMER_ID}"
  fi
  echo "$arn"
}

listener_arn() {
  awsr elbv2 describe-listeners --load-balancer-arn "$1" \
    --query "Listeners[?Port==\`${2}\`].ListenerArn | [0]" --output text
}

listener_target() {
  awsr elbv2 describe-listeners --listener-arns "$1" \
    --query 'Listeners[0].DefaultActions[0].TargetGroupArn' --output text
}

ensure_listener() {
  local nlb="$1" port="$2" tg="$3" lst
  lst="$(listener_arn "$nlb" "$port")"
  if [[ -n "$lst" && "$lst" != "None" ]]; then
    # Never repoint a port that already serves something else (e.g. a tenant onboarded by hand).
    [[ "$(listener_target "$lst")" == "$tg" ]] || die "NLB port ${port} already forwards to another target group"
    log "listener :${port} already forwards to $(tg_name "$port")"
  else
    log "creating NLB listener :${port}"
    awsr elbv2 create-listener --load-balancer-arn "$nlb" --protocol TCP --port "$port" \
      --default-actions "Type=forward,TargetGroupArn=${tg}" >/dev/null
  fi
}

eks_up() {
  eks_settings
  step "namespace ${TENANT_NS}"
  kubectl create namespace "$TENANT_NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl label namespace "$TENANT_NS" "smtp-proxy/customer=${CUSTOMER_SLUG}" --overwrite >/dev/null

  step "copy the shared quarantine key"
  # quarantine-service accepts one shared key, so every proxy gets a copy of it.
  local qkey
  qkey="$(kubectl -n "$PLATFORM_NAMESPACE" get secret "$QUARANTINE_KEY_SECRET" \
            -o "jsonpath={.data.${QUARANTINE_KEY_SECRET_KEY}}" | base64 -d)"
  [[ -n "$qkey" ]] || die "secret ${PLATFORM_NAMESPACE}/${QUARANTINE_KEY_SECRET} has no ${QUARANTINE_KEY_SECRET_KEY}"
  kubectl -n "$TENANT_NS" create secret generic quarantine-api-key \
    --from-file=api-key=<(printf '%s' "$qkey") --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  ensure_policy_key "$TENANT_NS" policy-api-key

  step "shared NLB target groups and listeners"
  local nlb vpc smtp_tg sub_tg dns
  nlb="$(nlb_arn)"
  [[ -n "$nlb" && "$nlb" != "None" ]] || die "shared NLB ${SHARED_NLB_NAME} not found (bootstrap-aws.sh shared-nlb-up)"
  vpc="$(awsr eks describe-cluster --name "$CLUSTER_NAME" --query cluster.resourcesVpcConfig.vpcId --output text)"
  smtp_tg="$(ensure_tg "$SMTP_PORT" 25 "$vpc")"
  sub_tg="$(ensure_tg "$SUBMISSION_PORT" 587 "$vpc")"
  ensure_listener "$nlb" "$SMTP_PORT" "$smtp_tg"
  ensure_listener "$nlb" "$SUBMISSION_PORT" "$sub_tg"

  step "helm upgrade --install ${RELEASE}"
  helm upgrade --install "$RELEASE" "${HERE}/chart" \
    --namespace "$TENANT_NS" \
    --set-string customerId="$CUSTOMER_ID" \
    --set-string hostname="$MAIL_HOSTNAME" \
    --set-string image.repository="${IMAGE_REGISTRY}/smtp-proxy" \
    --set-string image.tag="$IMAGE_TAG" \
    --set-string smtp.relay.host="$RELAY_HOST" \
    --set smtp.relay.port="$RELAY_PORT" \
    --set-string smtp.scan.clamavHost="clamav.${SCAN_NAMESPACE}.svc.cluster.local" \
    --set smtp.scan.clamavPort=3310 \
    --set-string smtp.scan.presidioUrl="http://presidio-analyzer.${SCAN_NAMESPACE}.svc.cluster.local:3000" \
    --set-string smtp.quarantine.apiUrl="http://quarantine-service.${PLATFORM_NAMESPACE}.svc.cluster.local:8081" \
    --set-string smtp.quarantine.apiKeySecretName=quarantine-api-key \
    --set-string smtp.policy.apiUrl="${POLICY_API_BASE}/api/v1/policies/${CUSTOMER_ID}" \
    --set-string smtp.policy.apiKeySecretName=policy-api-key \
    --set targetGroupBinding.enabled=true \
    --set-string targetGroupBinding.smtpTargetGroupArn="$smtp_tg" \
    --set-string targetGroupBinding.submissionTargetGroupArn="$sub_tg" \
    --set tls.enabled="$TLS_ENABLED" \
    --set-string tls.issuerRef.name="$TLS_ISSUER" \
    --wait --timeout 10m

  dns="$(awsr elbv2 describe-load-balancers --names "$SHARED_NLB_NAME" \
           --query 'LoadBalancers[0].DNSName' --output text)"
  report "${RELEASE} ready in ${TENANT_NS}: ${dns} smtp :${SMTP_PORT}, submission :${SUBMISSION_PORT}"
}

eks_down() {
  eks_settings
  if helm_installed "$TENANT_NS"; then
    step "helm uninstall ${RELEASE}"
    helm uninstall -n "$TENANT_NS" "$RELEASE" --wait --timeout 5m
  fi

  step "NLB listeners and target groups"
  local nlb port tg lst i
  nlb="$(nlb_arn 2>/dev/null || true)"
  for port in "$SMTP_PORT" "$SUBMISSION_PORT"; do
    tg="$(tg_arn "$port")"
    [[ -n "$tg" && "$tg" != "None" ]] || continue
    [[ "$(tg_owner "$tg")" == "$CUSTOMER_ID" ]] || { log "$(tg_name "$port") is not ${CUSTOMER_ID}'s; leaving it"; continue; }
    if [[ -n "$nlb" && "$nlb" != "None" ]]; then
      lst="$(listener_arn "$nlb" "$port")"
      if [[ -n "$lst" && "$lst" != "None" && "$(listener_target "$lst")" == "$tg" ]]; then
        log "deleting NLB listener :${port}"
        awsr elbv2 delete-listener --listener-arn "$lst"
      fi
    fi
    # The load balancer controller deregisters targets asynchronously; retry until it lets go.
    for i in $(seq 1 12); do
      awsr elbv2 delete-target-group --target-group-arn "$tg" 2>/dev/null && { log "deleted $(tg_name "$port")"; break; }
      (( i == 12 )) && die "target group $(tg_name "$port") is still in use"
      sleep 10
    done
  done

  step "namespace ${TENANT_NS}"
  kubectl delete namespace "$TENANT_NS" --ignore-not-found --wait=true --timeout=5m
  report "${RELEASE} removed (namespace ${TENANT_NS}, NLB ports ${SMTP_PORT}/${SUBMISSION_PORT})"
}

#--------------------------------------------------------------------

validate
case "${PROVISIONING_TARGET}:${ACTION}" in
  lean:up)   lean_up ;;
  lean:down) lean_down ;;
  eks:up)    eks_up ;;
  eks:down)  eks_down ;;
  *) die "usage: provision.sh up|down with PROVISIONING_TARGET=lean|eks (got ${PROVISIONING_TARGET}:${ACTION})" ;;
esac
log "done"
