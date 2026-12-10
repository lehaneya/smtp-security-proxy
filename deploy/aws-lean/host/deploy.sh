#!/usr/bin/env bash
# Runs ON the lean EC2 instance (as root, via SSM send-command from lean-up.sh deploy).
# Applies the full stack to k3s from the extracted release bundle.
set -euo pipefail

RELEASE="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
set -a; source "${RELEASE}/lean.env"; set +a

export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
# Kubernetes names can't contain "_", which customer IDs can.
export CUSTOMER_SLUG="${CUSTOMER_ID//_/-}"
CERT_MANAGER_VERSION="v1.16.2"

log() { printf '[host-deploy] %s\n' "$*"; }
die() { printf '[host-deploy] ERROR: %s\n' "$*" >&2; exit 1; }

# envsubst only these names so shell snippets inside manifests ($VAR) survive.
# shellcheck disable=SC2016  # literal var names for envsubst's allow-list
SUBST_VARS='${NAMESPACE} ${S3_BUCKET} ${AWS_REGION} ${CUSTOMER_ID} ${CUSTOMER_SLUG} ${MAIL_HOSTNAME} ${RELAY_HOST} ${RELAY_PORT} ${IMAGE_REGISTRY} ${IMAGE_TAG} ${LE_EMAIL} ${TLS_ENABLED} ${PORTAL_OIDC_ISSUER_URI} ${PORTAL_OIDC_CLIENT_ID}'
# Older bundles predate the portal settings.
export PORTAL_HOSTNAME="${PORTAL_HOSTNAME:-}" PORTAL_OIDC_ISSUER_URI="${PORTAL_OIDC_ISSUER_URI:-}" \
       PORTAL_OIDC_CLIENT_ID="${PORTAL_OIDC_CLIENT_ID:-}" PORTAL_OIDC_LOGOUT_URL="${PORTAL_OIDC_LOGOUT_URL:-}"
render() { envsubst "$SUBST_VARS" <"$1"; }

ssm_get() {
  aws ssm get-parameter --region "$AWS_REGION" --with-decryption \
    --name "${SSM_PREFIX}/$1" --query Parameter.Value --output text
}

wait_for_k3s() {
  local i
  for i in $(seq 1 60); do
    [[ -f /var/lib/smtp-proxy-lean/bootstrapped ]] && grep -q ' Ready' <<<"$(kubectl get nodes 2>/dev/null)" && return
    log "waiting for first-boot bootstrap / k3s (${i}/60)"
    sleep 10
  done
  die "k3s is not ready — check /var/log/cloud-init-output.log"
}

apply_secrets() {
  log "syncing secrets from SSM ${SSM_PREFIX}/* into Secret lean-secrets"
  kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n "$NAMESPACE" create secret generic lean-secrets \
    --from-literal=db-password="$(ssm_get db-password)" \
    --from-literal=management-api-key="$(ssm_get management-api-key)" \
    --from-literal=quarantine-api-key="$(ssm_get quarantine-api-key)" \
    --from-literal=policy-reader-key="$(ssm_get policy-reader-key)" \
    --from-literal=provisioner-key="$(ssm_get provisioner-key)" \
    --dry-run=client -o yaml | kubectl apply -f -

  # ai-gateway provider keys (Phase 10a), each optional: without one the gateway answers 503
  # UNCONFIGURED and the proxy applies the tenant's AI failure mode. Only this Secret holds them.
  local ai_args=() name param value
  for name in anthropic gemini openai; do
    param="ai-${name}-api-key"
    if value="$(ssm_get "$param" 2>/dev/null)" && [[ -n "$value" && "$value" != None ]]; then
      ai_args+=(--from-literal="${name}-api-key=${value}")
    fi
  done
  kubectl -n "$NAMESPACE" create secret generic ai-gateway-secrets "${ai_args[@]}" \
    --dry-run=client -o yaml | kubectl apply -f -

  # Private GHCR images: store a read:packages token at ${SSM_PREFIX}/ghcr-token
  # and set GHCR_USER in lean.env. Public images need nothing.
  if [[ -n "${GHCR_USER:-}" ]]; then
    local token; token="$(ssm_get ghcr-token)" || die "GHCR_USER set but ${SSM_PREFIX}/ghcr-token missing"
    kubectl -n "$NAMESPACE" create secret docker-registry ghcr-pull \
      --docker-server=ghcr.io --docker-username="$GHCR_USER" --docker-password="$token" \
      --dry-run=client -o yaml | kubectl apply -f -
    # default: the smtp-proxy pods. The other two come from k8s/ (created on first deploy).
    local sa
    for sa in default management-api tenant-provisioner ai-gateway; do
      kubectl -n "$NAMESPACE" create serviceaccount "$sa" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
      kubectl -n "$NAMESPACE" patch serviceaccount "$sa" \
        -p '{"imagePullSecrets":[{"name":"ghcr-pull"}]}'
    done
  fi
}

# cert-manager is always installed: it issues the internal CA and the in-cluster service
# certificates (Phase 12, #76). TLS_ENABLED only controls the public Let's Encrypt issuer.
install_cert_manager() {
  if ! helm status -n cert-manager cert-manager >/dev/null 2>&1; then
    log "installing cert-manager ${CERT_MANAGER_VERSION}"
    helm repo add jetstack https://charts.jetstack.io >/dev/null 2>&1 || true
    helm repo update jetstack >/dev/null
    helm upgrade --install cert-manager jetstack/cert-manager --version "$CERT_MANAGER_VERSION" \
      --namespace cert-manager --create-namespace --set crds.enabled=true \
      --set resources.requests.memory=64Mi --set webhook.resources.requests.memory=32Mi \
      --set cainjector.resources.requests.memory=64Mi --wait
  fi
  if [[ "$TLS_ENABLED" == "true" ]]; then
    render "${RELEASE}/cluster-issuer-lean.yaml" | kubectl apply -f -
  else
    log "TLS_ENABLED=false — no Let's Encrypt issuer (internal TLS still on)"
  fi
}

# The internal CA's public certificate, for clients: ConfigMap (pods, jobs) and Secret (Traefik's
# ServersTransport reads CAs from Secrets). Never the CA key, which stays in Secret internal-ca.
publish_internal_ca() {
  log "waiting for the internal CA and service certificates"
  kubectl -n "$NAMESPACE" wait --for=condition=Ready --timeout=180s certificate --all
  local ca; ca="$(mktemp)"
  kubectl -n "$NAMESPACE" get secret internal-ca -o jsonpath='{.data.ca\.crt}' | base64 -d >"$ca"
  [[ -s "$ca" ]] || die "internal CA certificate is empty"
  kubectl -n "$NAMESPACE" create configmap internal-ca-bundle --from-file=ca.crt="$ca" \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n "$NAMESPACE" create secret generic internal-ca-bundle --from-file=ca.crt="$ca" \
    --from-file=tls.ca="$ca" --dry-run=client -o yaml | kubectl apply -f -
  cp "$ca" "${RELEASE}/internal-ca.crt"
  rm -f "$ca"
}

apply_stack() {
  log "applying platform manifests to namespace ${NAMESPACE}"
  local f
  # Namespace and internal CA first: every other manifest mounts its certificates.
  render "${RELEASE}/k8s/00-namespace.yaml" | kubectl apply -f -
  render "${RELEASE}/k8s/05-internal-ca.yaml" | kubectl apply -f -
  publish_internal_ca
  for f in "${RELEASE}"/k8s/*.yaml; do
    render "$f" | kubectl apply -f -
  done
  log "waiting for postgres"
  kubectl -n "$NAMESPACE" rollout status statefulset/postgres --timeout=300s
  log "waiting for clamav + presidio (first start downloads ~300 MB of signatures)"
  kubectl -n "$NAMESPACE" rollout status deploy/clamav --timeout=900s
  kubectl -n "$NAMESPACE" rollout status deploy/presidio-analyzer --timeout=600s
  log "waiting for management-api + quarantine-service"
  kubectl -n "$NAMESPACE" rollout status deploy/quarantine-service --timeout=600s
  kubectl -n "$NAMESPACE" rollout status deploy/management-api --timeout=600s
  kubectl -n "$NAMESPACE" rollout status deploy/ai-gateway --timeout=300s
}

provision_tenant() {
  log "provisioning tenant ${CUSTOMER_ID} via management-api"
  kubectl -n "$NAMESPACE" delete job "tenant-provision-${CUSTOMER_SLUG}" --ignore-not-found >/dev/null
  render "${RELEASE}/host/tenant-provision-job.yaml" | kubectl apply -f -
  kubectl -n "$NAMESPACE" wait --for=condition=Complete --timeout=180s "job/tenant-provision-${CUSTOMER_SLUG}" \
    || { kubectl -n "$NAMESPACE" logs "job/tenant-provision-${CUSTOMER_SLUG}" || true; die "tenant provisioning failed"; }
}

# Issues this tenant's own management-api key (read-only, scoped to its policy) and stores
# it in a Secret for the proxy. Runs once: an existing Secret is kept, so re-deploys don't
# pile up keys. Rotate with: issue a new key via /admin/v1/tenants/<id>/api-keys, replace
# the Secret, restart the proxy, then revoke the old key.
POLICY_KEY_SECRET="smtp-proxy-${CUSTOMER_SLUG}-policy-api-key"
issue_policy_api_key() {
  if kubectl -n "$NAMESPACE" get secret "$POLICY_KEY_SECRET" >/dev/null 2>&1; then
    log "policy API key Secret ${POLICY_KEY_SECRET} exists — keeping it"
    return
  fi
  log "issuing a tenant API key for ${CUSTOMER_ID}'s smtp-proxy"
  local port=18080 pf_pid key="" i admin_key
  admin_key="$(kubectl -n "$NAMESPACE" get secret lean-secrets -o jsonpath='{.data.management-api-key}' | base64 -d)"
  kubectl -n "$NAMESPACE" port-forward svc/management-api "${port}:8080" >/dev/null 2>&1 &
  pf_pid=$!
  # HTTPS with the internal CA verified: name the service, connect to the port-forward.
  local tls=(--cacert "${RELEASE}/internal-ca.crt" --resolve "management-api:${port}:127.0.0.1")
  for i in $(seq 1 30); do
    curl -fsS "${tls[@]}" -o /dev/null "https://management-api:${port}/actuator/health" 2>/dev/null && break
    sleep 1
  done
  # Header from a file descriptor so the admin key never appears in the process list.
  key="$(curl -fsS "${tls[@]}" -X POST -H @<(printf 'X-API-Key: %s\n' "$admin_key") \
           -H 'Content-Type: application/json' \
           --data "{\"description\":\"smtp-proxy-${CUSTOMER_SLUG}\"}" \
           "https://management-api:${port}/admin/v1/tenants/${CUSTOMER_ID}/api-keys" | jq -r '.key')" || key=""
  kill "$pf_pid" 2>/dev/null || true
  [[ -n "$key" && "$key" != "null" ]] || die "could not issue a policy API key for ${CUSTOMER_ID}"
  kubectl -n "$NAMESPACE" create secret generic "$POLICY_KEY_SECRET" --from-literal=api-key="$key"
}

install_smtp_proxy() {
  local policy="${RELEASE}/policy.yaml"
  if [[ ! -f "$policy" ]]; then
    render "${RELEASE}/policy-default.yaml" >"${RELEASE}/policy.rendered.yaml"
    policy="${RELEASE}/policy.rendered.yaml"
  fi
  local release="smtp-proxy-${CUSTOMER_SLUG}"
  log "helm upgrade --install ${release}"
  helm upgrade --install "$release" "${RELEASE}/chart" \
    --namespace "$NAMESPACE" \
    -f "${RELEASE}/values-lean.yaml" \
    --set-string customerId="$CUSTOMER_ID" \
    --set-string hostname="$MAIL_HOSTNAME" \
    --set-string image.repository="${IMAGE_REGISTRY}/smtp-proxy" \
    --set-string image.tag="$IMAGE_TAG" \
    --set-string smtp.relay.host="$RELAY_HOST" \
    --set smtp.relay.port="$RELAY_PORT" \
    --set tls.enabled="$TLS_ENABLED" \
    --set-file smtp.policy.inline="$policy" \
    --set-string smtp.policy.apiUrl="https://management-api:8080/api/v1/policies/${CUSTOMER_ID}" \
    --set-string smtp.policy.apiKeySecretName="$POLICY_KEY_SECRET" \
    --wait --timeout 10m
}

# The customer portal (Phase 9f): the SPA at https://${PORTAL_HOSTNAME}/ and management-api's
# /api and /admin on the same host through Traefik, so the browser makes no cross-origin calls.
# X-API-Key is stripped on that public route; keys are for in-cluster callers only.
install_portal() {
  if [[ -z "$PORTAL_HOSTNAME" ]]; then
    log "PORTAL_HOSTNAME not set — skipping the portal"
    return
  fi
  local pull=()
  [[ -n "${GHCR_USER:-}" ]] && pull=(--set "imagePullSecrets[0].name=ghcr-pull")
  log "helm upgrade --install portal (https://${PORTAL_HOSTNAME}/)"
  helm upgrade --install portal "${RELEASE}/portal-chart" \
    --namespace "$NAMESPACE" \
    --set-string hostname="$PORTAL_HOSTNAME" \
    --set-string image.repository="${IMAGE_REGISTRY}/portal" \
    --set-string image.tag="$IMAGE_TAG" \
    --set-string image.pullPolicy=Always \
    --set ingress.tls.enabled="$TLS_ENABLED" \
    --set-string config.oidc.authority="$PORTAL_OIDC_ISSUER_URI" \
    --set-string config.oidc.clientId="$PORTAL_OIDC_CLIENT_ID" \
    --set-string config.oidc.logoutUrl="$PORTAL_OIDC_LOGOUT_URL" \
    "${pull[@]}" \
    --wait --timeout 5m
}

wait_for_k3s
apply_secrets
install_cert_manager
apply_stack
provision_tenant
issue_policy_api_key
install_smtp_proxy
install_portal

log "done"
kubectl -n "$NAMESPACE" get pods -o wide
kubectl -n "$NAMESPACE" get svc
