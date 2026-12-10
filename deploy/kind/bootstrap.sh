#!/usr/bin/env bash
# Boots a kind cluster with the full SMTP-proxy stack for end-to-end testing.
set -euo pipefail

CLUSTER=smtp-proxy-e2e
NS=smtp-e2e
HERE="$(cd "$(dirname "$0")" && pwd)"

APP_DEPLOYS=(deploy/management-api deploy/quarantine-service deploy/smtp-proxy deploy/ai-gateway)
CERT_MANAGER_VERSION="v1.16.2"   # same as the lean deploy
# The internal CA's certificate, written here for the e2e scripts (curl --cacert, Node).
CA_FILE="${HERE}/.internal-ca.crt"

kind_create() {
  if ! grep -qx "${CLUSTER}" < <(kind get clusters 2>/dev/null); then
    kind create cluster --config "${HERE}/kind-config.yaml"
  fi
}

load_images() {
  for img in smtp-proxy:local management-api:local quarantine-service:local ai-gateway:local; do
    if docker image inspect "$img" >/dev/null 2>&1; then
      kind load docker-image "$img" --name "$CLUSTER"
    else
      echo "WARN: $img not found in local docker" >&2
    fi
  done
}

# Internal TLS (Phase 12, #76): cert-manager issues the internal CA and every service's
# certificate; the CA's public certificate is published as ConfigMap internal-ca-bundle.
install_internal_ca() {
  if ! kubectl get deploy -n cert-manager cert-manager-webhook >/dev/null 2>&1; then
    echo "[bootstrap] Installing cert-manager ${CERT_MANAGER_VERSION}"
    kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/${CERT_MANAGER_VERSION}/cert-manager.yaml"
  fi
  kubectl -n cert-manager wait --for=condition=Available --timeout=300s \
    deploy/cert-manager deploy/cert-manager-webhook deploy/cert-manager-cainjector
  # The webhook can be Available a moment before it answers; retry the first apply.
  local i
  for i in $(seq 1 30); do
    kubectl apply -f "${HERE}/05-internal-ca.yaml" >/dev/null 2>&1 && break
    sleep 2
  done
  kubectl apply -f "${HERE}/05-internal-ca.yaml"
  kubectl -n "$NS" wait --for=condition=Ready --timeout=180s certificate --all
  kubectl -n "$NS" get secret internal-ca -o jsonpath='{.data.ca\.crt}' | base64 -d >"$CA_FILE"
  [[ -s "$CA_FILE" ]] || { echo "internal CA certificate is empty" >&2; exit 1; }
  kubectl -n "$NS" create configmap internal-ca-bundle --from-file=ca.crt="$CA_FILE" \
    --dry-run=client -o yaml | kubectl apply -f -
}

apply_core_dependencies() {
  kubectl apply -f "${HERE}/00-namespace.yaml"
  install_internal_ca
  kubectl apply -f "${HERE}/10-postgres.yaml"
  kubectl apply -f "${HERE}/11-s3.yaml"
  kubectl apply -f "${HERE}/12-clamav.yaml"
  kubectl apply -f "${HERE}/13-presidio.yaml"
  kubectl apply -f "${HERE}/14-mailhog.yaml"
  kubectl apply -f "${HERE}/16-mock-oidc.yaml"
  # 300 s: a fresh cluster pulls every image first (LocalStack alone is ~440 MB).
  kubectl -n "$NS" wait --for=condition=Available --timeout=300s deploy/postgres deploy/s3 deploy/mailhog deploy/mock-oidc
  # The proxy's PII scans fail until Presidio serves /health. 600 s covers the image pull plus
  # one restart by its startup probe if a cold start hangs.
  echo "[bootstrap] Waiting for presidio-analyzer"
  kubectl -n "$NS" wait --for=condition=Available --timeout=600s deploy/presidio-analyzer
  # Wait for the rollout, not just Available: an older ClamAV pod can stay Available while the
  # new one loads signatures, and the Service would route to a pod without the TLS sidecar.
  echo "[bootstrap] Waiting for clamav (first start loads the signature database)"
  kubectl -n "$NS" rollout status deploy/clamav --timeout=900s
}

reset_databases() {
  echo "[bootstrap] Dropping and recreating management_api and quarantine databases"
  kubectl -n "$NS" wait --for=condition=Available --timeout=120s deploy/postgres
  local pod
  pod="$(kubectl -n "$NS" get pod -l app=postgres -o jsonpath='{.items[0].metadata.name}')"
  kubectl -n "$NS" exec "$pod" -- sh -c '
    until pg_isready -U smtp_proxy >/dev/null 2>&1; do sleep 1; done
    psql -U smtp_proxy -d smtp_proxy -v ON_ERROR_STOP=1 <<SQL
DROP DATABASE IF EXISTS management_api WITH (FORCE);
DROP DATABASE IF EXISTS quarantine WITH (FORCE);
CREATE DATABASE management_api;
CREATE DATABASE quarantine;
SQL
  '
}

apply_apps() {
  kubectl apply -f "${HERE}/20-management-api.yaml"
  kubectl apply -f "${HERE}/21-quarantine-service.yaml"
  kubectl apply -f "${HERE}/22-smtp-proxy.yaml"
  kubectl apply -f "${HERE}/23-ai-gateway.yaml"
  # Force pods to use newly loaded :local images. With imagePullPolicy=IfNotPresent
  # and a stable :local tag, an existing cluster otherwise keeps the old image.
  kubectl -n "$NS" rollout restart "${APP_DEPLOYS[@]}"
  for d in "${APP_DEPLOYS[@]}"; do
    kubectl -n "$NS" rollout status "$d" --timeout=240s
  done
}

cmd="${1:-up}"
case "$cmd" in
  up)
    kind_create
    load_images
    apply_core_dependencies
    if [[ "${RESET_DBS:-0}" == "1" ]]; then
      reset_databases
    fi
    apply_apps
    kubectl -n "$NS" get pods -o wide
    ;;
  reset)
    reset_databases
    # Restart app deployments so they re-run migrations against the fresh DBs.
    if kubectl -n "$NS" get deploy management-api >/dev/null 2>&1; then
      kubectl -n "$NS" rollout restart "${APP_DEPLOYS[@]}"
      for d in "${APP_DEPLOYS[@]}"; do
        kubectl -n "$NS" rollout status "$d" --timeout=240s
      done
    fi
    ;;
  down)
    kind delete cluster --name "$CLUSTER"
    ;;
  status)
    kubectl -n "$NS" get pods,svc,deploy
    ;;
  *)
    echo "usage: $0 [up|reset|down|status]" >&2
    echo "  RESET_DBS=1 $0 up   # also drops/recreates management_api and quarantine DBs" >&2
    exit 1
    ;;
esac
