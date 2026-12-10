#!/usr/bin/env bash
# Two-phase AWS provisioning for the SMTP Mail Proxy SaaS:
#
#   platform-up                  one-time per environment: EKS, ONE shared RDS
#                                Postgres (db.t4g.small, single database `smtpproxy`),
#                                cert-manager, in-cluster ClamAV + Presidio.
#
#   tenant-up <CUSTOMER_ID>      per-customer: namespace, db-credentials Secret
#                                pointing at the shared RDS, IRSA SA bound to a per-
#                                customer S3 prefix policy, Helm release. Then calls
#                                the management-api admin endpoint to create the
#                                tenant_<CUSTOMER_ID> schema in BOTH service DBs.
#
# Schemas are created by the application (Hibernate multi-tenancy + Flyway), not by
# this script — there is no `db_init` Job.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../.." && pwd)"

: "${AWS_REGION:=us-east-1}"
: "${CLUSTER_NAME:=smtp-proxy-prod}"
: "${SHARED_RDS_INSTANCE_ID:=smtp-proxy-shared}"
: "${SHARED_RDS_INSTANCE_CLASS:=db.t4g.small}"
: "${SHARED_RDS_ALLOCATED_STORAGE:=20}"
: "${SHARED_RDS_MAX_ALLOCATED_STORAGE:=100}"
: "${SHARED_RDS_DATABASE:=smtpproxy}"
: "${SHARED_RDS_MASTER_USER:=smtp_proxy}"
: "${SHARED_RDS_SECRET_NAME:=smtp-proxy/shared/db}"
: "${SHARED_S3_BUCKET_PREFIX:=smtp-proxy-quarantine-shared}"
: "${SCAN_NAMESPACE:=scanning}"
: "${IRSA_POLICY_PREFIX:=smtp-proxy-quarantine-s3}"
: "${IRSA_SERVICE_ACCOUNT:=quarantine-service}"
: "${QUARANTINE_API_KEY_SECRET:=quarantine-api-key}"
: "${MANAGEMENT_API_HOST:=management-api.smtp-system.svc.cluster.local}"
: "${MANAGEMENT_API_PORT:=8080}"
: "${MANAGEMENT_API_NAMESPACE:=smtp-system}"
: "${POLICY_API_KEY_SECRET:=policy-api-key}"
: "${SHARED_NLB_NAME:=smtp-proxy-shared}"
: "${AWS_LB_CONTROLLER_VERSION:=1.8.1}"
## First port assigned to a tenant's SMTP listener on the shared NLB. Each
## tenant consumes two ports: SMTP (BASE + 2*N) and submission (BASE + 2*N + 1).
: "${TENANT_PORT_BASE:=2500}"

ACCOUNT_ID=""
S3_BUCKET=""

log()  { printf '\033[1;34m[bootstrap-aws]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[bootstrap-aws]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[bootstrap-aws]\033[0m %s\n' "$*" >&2; exit 1; }

require_bin() { command -v "$1" >/dev/null 2>&1 || die "missing required binary: $1"; }

preflight() {
  for bin in aws eksctl kubectl helm jq envsubst; do require_bin "$bin"; done
  ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
  [[ -n "$ACCOUNT_ID" ]] || die "aws sts get-caller-identity failed — check AWS credentials"
  : "${S3_BUCKET:=${SHARED_S3_BUCKET_PREFIX}-${ACCOUNT_ID}}"
  log "account=${ACCOUNT_ID} region=${AWS_REGION} cluster=${CLUSTER_NAME}"
}

eks_up() {
  if eksctl get cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" >/dev/null 2>&1; then
    log "EKS cluster ${CLUSTER_NAME} already exists — skipping create"
  else
    log "creating EKS cluster ${CLUSTER_NAME} (this takes ~15 min)"
    CLUSTER_NAME="$CLUSTER_NAME" AWS_REGION="$AWS_REGION" \
      envsubst <"${HERE}/cluster.yaml" | eksctl create cluster -f -
  fi
  aws eks update-kubeconfig --name "$CLUSTER_NAME" --region "$AWS_REGION" >/dev/null
}

shared_rds_master_password() {
  if aws secretsmanager describe-secret --secret-id "$SHARED_RDS_SECRET_NAME" --region "$AWS_REGION" >/dev/null 2>&1; then
    aws secretsmanager get-secret-value --secret-id "$SHARED_RDS_SECRET_NAME" --region "$AWS_REGION" \
      --query SecretString --output text | jq -r '.password'
  else
    local pw
    pw="$(aws secretsmanager get-random-password --exclude-punctuation --password-length 32 \
          --region "$AWS_REGION" --query RandomPassword --output text)"
    aws secretsmanager create-secret --name "$SHARED_RDS_SECRET_NAME" --region "$AWS_REGION" \
      --secret-string "$(jq -nc --arg u "$SHARED_RDS_MASTER_USER" --arg p "$pw" '{username:$u,password:$p}')" \
      >/dev/null
    printf '%s' "$pw"
  fi
}

shared_rds_up() {
  local vpc_id node_sg subnets db_sg_id db_subnet_group="${SHARED_RDS_INSTANCE_ID}-subnets"
  vpc_id="$(aws eks describe-cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
            --query 'cluster.resourcesVpcConfig.vpcId' --output text)"
  subnets="$(aws ec2 describe-subnets --region "$AWS_REGION" \
             --filters "Name=vpc-id,Values=$vpc_id" "Name=tag:aws:cloudformation:logical-id,Values=SubnetPrivate*" \
             --query 'Subnets[].SubnetId' --output text)"
  [[ -n "$subnets" ]] || die "no private subnets found in VPC $vpc_id — eksctl should have created them"
  node_sg="$(aws ec2 describe-security-groups --region "$AWS_REGION" \
             --filters "Name=vpc-id,Values=$vpc_id" "Name=tag:aws:eks:cluster-name,Values=$CLUSTER_NAME" \
             --query 'SecurityGroups[0].GroupId' --output text)"
  [[ "$node_sg" != "None" && -n "$node_sg" ]] || die "could not find EKS node security group"

  if ! aws rds describe-db-subnet-groups --db-subnet-group-name "$db_subnet_group" --region "$AWS_REGION" >/dev/null 2>&1; then
    log "creating RDS DB subnet group ${db_subnet_group}"
    aws rds create-db-subnet-group --db-subnet-group-name "$db_subnet_group" \
      --db-subnet-group-description "smtp-proxy shared" \
      --subnet-ids $subnets --region "$AWS_REGION" >/dev/null
  fi

  db_sg_id="$(aws ec2 describe-security-groups --region "$AWS_REGION" \
              --filters "Name=vpc-id,Values=$vpc_id" "Name=group-name,Values=${SHARED_RDS_INSTANCE_ID}-sg" \
              --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || true)"
  if [[ -z "$db_sg_id" || "$db_sg_id" == "None" ]]; then
    log "creating RDS security group"
    db_sg_id="$(aws ec2 create-security-group --region "$AWS_REGION" \
                --group-name "${SHARED_RDS_INSTANCE_ID}-sg" --description "smtp-proxy shared RDS" \
                --vpc-id "$vpc_id" --query GroupId --output text)"
    aws ec2 authorize-security-group-ingress --region "$AWS_REGION" \
      --group-id "$db_sg_id" --protocol tcp --port 5432 --source-group "$node_sg" >/dev/null
  fi

  if aws rds describe-db-instances --db-instance-identifier "$SHARED_RDS_INSTANCE_ID" --region "$AWS_REGION" >/dev/null 2>&1; then
    log "RDS instance ${SHARED_RDS_INSTANCE_ID} already exists — skipping create"
  else
    local pw; pw="$(shared_rds_master_password)"
    log "creating shared RDS Postgres instance ${SHARED_RDS_INSTANCE_ID} (${SHARED_RDS_INSTANCE_CLASS})"
    aws rds create-db-instance --region "$AWS_REGION" \
      --db-instance-identifier "$SHARED_RDS_INSTANCE_ID" \
      --db-instance-class "$SHARED_RDS_INSTANCE_CLASS" \
      --engine postgres --engine-version 16 \
      --db-name "$SHARED_RDS_DATABASE" \
      --allocated-storage "$SHARED_RDS_ALLOCATED_STORAGE" \
      --max-allocated-storage "$SHARED_RDS_MAX_ALLOCATED_STORAGE" \
      --storage-type gp3 --storage-encrypted \
      --master-username "$SHARED_RDS_MASTER_USER" --master-user-password "$pw" \
      --db-subnet-group-name "$db_subnet_group" --vpc-security-group-ids "$db_sg_id" \
      --no-publicly-accessible --backup-retention-period 7 \
      --tags "Key=project,Value=smtp-mail-proxy" "Key=tier,Value=shared" >/dev/null
  fi

  log "waiting for RDS ${SHARED_RDS_INSTANCE_ID} to be available (~5–10 min)"
  aws rds wait db-instance-available --db-instance-identifier "$SHARED_RDS_INSTANCE_ID" --region "$AWS_REGION"
}

shared_rds_endpoint() {
  aws rds describe-db-instances --db-instance-identifier "$SHARED_RDS_INSTANCE_ID" --region "$AWS_REGION" \
    --query 'DBInstances[0].Endpoint.Address' --output text
}

shared_s3_up() {
  if aws s3api head-bucket --bucket "$S3_BUCKET" --region "$AWS_REGION" >/dev/null 2>&1; then
    log "S3 bucket ${S3_BUCKET} already exists — skipping create"
  else
    log "creating shared S3 bucket ${S3_BUCKET}"
    if [[ "$AWS_REGION" == "us-east-1" ]]; then
      aws s3api create-bucket --bucket "$S3_BUCKET" --region "$AWS_REGION" >/dev/null
    else
      aws s3api create-bucket --bucket "$S3_BUCKET" --region "$AWS_REGION" \
        --create-bucket-configuration "LocationConstraint=$AWS_REGION" >/dev/null
    fi
  fi
  aws s3api put-public-access-block --bucket "$S3_BUCKET" \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true >/dev/null
  aws s3api put-bucket-encryption --bucket "$S3_BUCKET" --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}' >/dev/null
  aws s3api put-bucket-versioning --bucket "$S3_BUCKET" --versioning-configuration Status=Enabled >/dev/null
}

certmanager_up() {
  : "${LE_EMAIL:?LE_EMAIL is required (cert-manager ACME contact)}"
  if helm status -n cert-manager cert-manager >/dev/null 2>&1; then
    log "cert-manager already installed — skipping"
  else
    log "installing cert-manager"
    helm repo add jetstack https://charts.jetstack.io >/dev/null 2>&1 || true
    helm repo update jetstack >/dev/null
    helm upgrade --install cert-manager jetstack/cert-manager \
      --namespace cert-manager --create-namespace \
      --set installCRDs=true --wait
  fi
  log "applying Let's Encrypt ClusterIssuer"
  LE_EMAIL="$LE_EMAIL" envsubst <"${HERE}/cluster-issuer.yaml" | kubectl apply -f -
}

scanning_up() {
  kubectl create namespace "$SCAN_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -f "${HERE}/clamav.yaml" -f "${HERE}/presidio.yaml"
  log "waiting for ClamAV + Presidio (ClamAV signature download takes 2–4 min)"
  kubectl -n "$SCAN_NAMESPACE" wait --for=condition=Available --timeout=600s deploy/clamav deploy/presidio-analyzer
}

#--------------------------------------------------------------------
# Shared NLB + AWS Load Balancer Controller (cost-optimization #4).
# A single NLB per cluster replaces one-NLB-per-tenant ($4.40/mo each).
# Per-tenant routing is port-based: see TENANT_PORT_BASE.
#--------------------------------------------------------------------

cluster_vpc_id() {
  aws eks describe-cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" \
    --query 'cluster.resourcesVpcConfig.vpcId' --output text
}

cluster_public_subnets() {
  local vpc_id="$1"
  aws ec2 describe-subnets --region "$AWS_REGION" \
    --filters "Name=vpc-id,Values=$vpc_id" "Name=tag:aws:cloudformation:logical-id,Values=SubnetPublic*" \
    --query 'Subnets[].SubnetId' --output text
}

aws_lb_controller_up() {
  if helm status -n kube-system aws-load-balancer-controller >/dev/null 2>&1; then
    log "AWS Load Balancer Controller already installed — skipping"
    return
  fi
  log "creating IAM policy + IRSA service account for aws-load-balancer-controller"
  local policy_arn="arn:aws:iam::${ACCOUNT_ID}:policy/AWSLoadBalancerControllerIAMPolicy"
  if ! aws iam get-policy --policy-arn "$policy_arn" >/dev/null 2>&1; then
    curl -fsSL "https://raw.githubusercontent.com/kubernetes-sigs/aws-load-balancer-controller/v${AWS_LB_CONTROLLER_VERSION}/docs/install/iam_policy.json" \
      -o /tmp/aws-lb-controller-iam-policy.json
    aws iam create-policy --policy-name AWSLoadBalancerControllerIAMPolicy \
      --policy-document file:///tmp/aws-lb-controller-iam-policy.json >/dev/null
  fi
  eksctl create iamserviceaccount \
    --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --namespace kube-system --name aws-load-balancer-controller \
    --attach-policy-arn "$policy_arn" \
    --override-existing-serviceaccounts --approve

  log "installing aws-load-balancer-controller via Helm"
  helm repo add eks https://aws.github.io/eks-charts >/dev/null 2>&1 || true
  helm repo update eks >/dev/null
  helm upgrade --install aws-load-balancer-controller eks/aws-load-balancer-controller \
    --namespace kube-system \
    --set "clusterName=${CLUSTER_NAME}" \
    --set serviceAccount.create=false \
    --set serviceAccount.name=aws-load-balancer-controller \
    --wait
}

shared_nlb_arn() {
  aws elbv2 describe-load-balancers --names "$SHARED_NLB_NAME" --region "$AWS_REGION" \
    --query 'LoadBalancers[0].LoadBalancerArn' --output text 2>/dev/null || true
}

shared_nlb_up() {
  preflight
  aws_lb_controller_up

  if [[ -n "$(shared_nlb_arn 2>/dev/null)" && "$(shared_nlb_arn)" != "None" ]]; then
    log "shared NLB ${SHARED_NLB_NAME} already exists — skipping"
    return
  fi
  local vpc_id; vpc_id="$(cluster_vpc_id)"
  local subnets; subnets="$(cluster_public_subnets "$vpc_id")"
  [[ -n "$subnets" ]] || die "no public subnets found in VPC $vpc_id — eksctl should have created them"

  log "creating shared NLB ${SHARED_NLB_NAME}"
  # shellcheck disable=SC2086 # subnets is intentionally word-split
  aws elbv2 create-load-balancer --region "$AWS_REGION" \
    --name "$SHARED_NLB_NAME" --type network --scheme internet-facing \
    --subnets $subnets \
    --tags "Key=project,Value=smtp-mail-proxy" "Key=tier,Value=shared" >/dev/null

  log "shared NLB DNS:"
  aws elbv2 describe-load-balancers --names "$SHARED_NLB_NAME" --region "$AWS_REGION" \
    --query 'LoadBalancers[0].DNSName' --output text
}

shared_nlb_down() {
  preflight
  local arn; arn="$(shared_nlb_arn)"
  [[ -n "$arn" && "$arn" != "None" ]] || { log "shared NLB ${SHARED_NLB_NAME} not present"; return; }
  log "deleting all listeners on ${SHARED_NLB_NAME}"
  aws elbv2 describe-listeners --load-balancer-arn "$arn" --region "$AWS_REGION" \
    --query 'Listeners[].ListenerArn' --output text 2>/dev/null \
    | tr '\t' '\n' | while read -r lst; do
        [[ -n "$lst" ]] && aws elbv2 delete-listener --listener-arn "$lst" --region "$AWS_REGION" || true
      done
  log "deleting NLB ${SHARED_NLB_NAME}"
  aws elbv2 delete-load-balancer --load-balancer-arn "$arn" --region "$AWS_REGION"
}

tenant_smtp_port()       { echo $((TENANT_PORT_BASE + 2 * $1)); }
tenant_submission_port() { echo $((TENANT_PORT_BASE + 2 * $1 + 1)); }

tenant_port_index() {
  local customer_id="$1"
  # Hash to a stable, small offset (0..999). Operators pin specific indexes by
  # exporting TENANT_PORT_INDEX_<CUSTOMER_ID>=<n>.
  local pin_var="TENANT_PORT_INDEX_${customer_id^^}"
  pin_var="${pin_var//-/_}"
  if [[ -n "${!pin_var:-}" ]]; then
    echo "${!pin_var}"
    return
  fi
  printf '%s' "$customer_id" | cksum | awk '{ print $1 % 1000 }'
}

tenant_target_group_arn() {
  local customer_id="$1"; local proto="$2"   # smtp | submission
  aws elbv2 describe-target-groups --names "smtp-proxy-${customer_id}-${proto}" --region "$AWS_REGION" \
    --query 'TargetGroups[0].TargetGroupArn' --output text 2>/dev/null || true
}

tenant_tg_up() {
  preflight
  : "${CUSTOMER_ID:?CUSTOMER_ID is required}"
  local customer_id="$CUSTOMER_ID"
  local nlb_arn; nlb_arn="$(shared_nlb_arn)"
  [[ -n "$nlb_arn" && "$nlb_arn" != "None" ]] || die "shared NLB not provisioned — run: $0 shared-nlb-up"
  local vpc_id; vpc_id="$(cluster_vpc_id)"

  local idx; idx="$(tenant_port_index "$customer_id")"
  local smtp_port submission_port
  smtp_port="$(tenant_smtp_port "$idx")"
  submission_port="$(tenant_submission_port "$idx")"

  log "tenant ${customer_id} ports: smtp=${smtp_port} submission=${submission_port}"

  for proto in smtp submission; do
    local tg_name="smtp-proxy-${customer_id}-${proto}"
    local container_port; container_port=25
    [[ "$proto" == "submission" ]] && container_port=587
    if [[ -z "$(tenant_target_group_arn "$customer_id" "$proto")" || "$(tenant_target_group_arn "$customer_id" "$proto")" == "None" ]]; then
      log "creating target group ${tg_name}"
      aws elbv2 create-target-group --region "$AWS_REGION" \
        --name "$tg_name" --protocol TCP --port "$container_port" \
        --vpc-id "$vpc_id" --target-type ip \
        --health-check-protocol TCP --health-check-port traffic-port >/dev/null
    fi
  done

  local smtp_tg submission_tg
  smtp_tg="$(tenant_target_group_arn "$customer_id" smtp)"
  submission_tg="$(tenant_target_group_arn "$customer_id" submission)"

  ensure_listener() {
    local nlb_port="$1" tg_arn="$2"
    if grep -q . <<<"$(aws elbv2 describe-listeners --load-balancer-arn "$nlb_arn" --region "$AWS_REGION" \
        --query "Listeners[?Port==\`${nlb_port}\`].ListenerArn" --output text)"; then
      log "listener on port ${nlb_port} already exists — skipping"
    else
      log "creating NLB listener port=${nlb_port} → ${tg_arn##*/}"
      aws elbv2 create-listener --region "$AWS_REGION" \
        --load-balancer-arn "$nlb_arn" --protocol TCP --port "$nlb_port" \
        --default-actions "Type=forward,TargetGroupArn=${tg_arn}" >/dev/null
    fi
  }
  ensure_listener "$smtp_port" "$smtp_tg"
  ensure_listener "$submission_port" "$submission_tg"

  cat <<EOF

================================================================================
Tenant ${customer_id} target groups + NLB listeners ready.

  Shared NLB DNS: $(aws elbv2 describe-load-balancers --names "$SHARED_NLB_NAME" --region "$AWS_REGION" --query 'LoadBalancers[0].DNSName' --output text)
  SMTP port:       ${smtp_port}    (target-group: ${smtp_tg##*/})
  Submission port: ${submission_port}    (target-group: ${submission_tg##*/})

Customer MX should resolve to the NLB DNS; their submission and SMTP traffic
should be sent to the ports above (NLB listener routing is port-based at L4).

Pass these ARNs to the helm install:
  --set targetGroupBinding.enabled=true \\
  --set targetGroupBinding.smtpTargetGroupArn=${smtp_tg} \\
  --set targetGroupBinding.submissionTargetGroupArn=${submission_tg}
================================================================================
EOF
}

tenant_tg_down() {
  preflight
  : "${CUSTOMER_ID:?CUSTOMER_ID is required}"
  local customer_id="$CUSTOMER_ID"
  local nlb_arn; nlb_arn="$(shared_nlb_arn)"
  if [[ -n "$nlb_arn" && "$nlb_arn" != "None" ]]; then
    local idx smtp_port submission_port
    idx="$(tenant_port_index "$customer_id")"
    smtp_port="$(tenant_smtp_port "$idx")"
    submission_port="$(tenant_submission_port "$idx")"
    for nlb_port in "$smtp_port" "$submission_port"; do
      local lst_arn
      lst_arn="$(aws elbv2 describe-listeners --load-balancer-arn "$nlb_arn" --region "$AWS_REGION" \
                  --query "Listeners[?Port==\`${nlb_port}\`].ListenerArn" --output text 2>/dev/null)"
      if [[ -n "$lst_arn" ]]; then
        log "deleting NLB listener on port ${nlb_port}"
        aws elbv2 delete-listener --listener-arn "$lst_arn" --region "$AWS_REGION" || true
      fi
    done
  fi
  for proto in smtp submission; do
    local tg_arn; tg_arn="$(tenant_target_group_arn "$customer_id" "$proto")"
    if [[ -n "$tg_arn" && "$tg_arn" != "None" ]]; then
      log "deleting target group smtp-proxy-${customer_id}-${proto}"
      aws elbv2 delete-target-group --target-group-arn "$tg_arn" --region "$AWS_REGION" || true
    fi
  done
}

platform_up() {
  preflight
  eks_up
  shared_s3_up
  shared_rds_up
  certmanager_up
  scanning_up

  local endpoint; endpoint="$(shared_rds_endpoint)"
  cat <<EOF

================================================================================
Platform is ready. Now onboard customers with:

  CUSTOMER_ID=acme-corp $0 tenant-up

Resources provisioned:
  EKS cluster:        ${CLUSTER_NAME} (${AWS_REGION})
  Shared RDS:         ${endpoint}  (database=${SHARED_RDS_DATABASE})
  Shared S3 bucket:   ${S3_BUCKET}
  RDS master secret:  AWS Secrets Manager → ${SHARED_RDS_SECRET_NAME}

Onboarding a customer creates:
  - K8s namespace smtp-<CUSTOMER_ID>
  - db-credentials Secret pointing at the shared RDS (DATABASE_URL=jdbc:postgresql://${endpoint}:5432/${SHARED_RDS_DATABASE})
  - IRSA ServiceAccount with S3 prefix policy for s3://${S3_BUCKET}/<CUSTOMER_ID>/*
  - Helm release smtp-proxy-<CUSTOMER_ID>
  - tenant_<CUSTOMER_ID> schemas in BOTH services' DBs (created by the app
    when management-api receives POST /admin/v1/tenants/<CUSTOMER_ID>)
================================================================================
EOF
}

#--------------------------------------------------------------------
# tenant-up — per-customer onboarding
#--------------------------------------------------------------------

tenant_irsa_policy_name() { echo "${IRSA_POLICY_PREFIX}-${1}"; }

tenant_irsa_up() {
  local customer_id="$1"
  local app_namespace="smtp-${customer_id}"
  local policy_name; policy_name="$(tenant_irsa_policy_name "$customer_id")"
  local policy_arn="arn:aws:iam::${ACCOUNT_ID}:policy/${policy_name}"

  if aws iam get-policy --policy-arn "$policy_arn" >/dev/null 2>&1; then
    log "IAM policy ${policy_name} already exists — skipping create"
  else
    log "creating IAM policy ${policy_name} scoped to s3://${S3_BUCKET}/${customer_id}/*"
    S3_BUCKET="$S3_BUCKET" CUSTOMER_ID="$customer_id" envsubst <"${HERE}/irsa-policy.json" \
      | aws iam create-policy --policy-name "$policy_name" \
          --policy-document file:///dev/stdin >/dev/null
  fi
  kubectl create namespace "$app_namespace" --dry-run=client -o yaml | kubectl apply -f -
  log "binding IAM policy to ServiceAccount ${IRSA_SERVICE_ACCOUNT} in ${app_namespace}"
  eksctl create iamserviceaccount \
    --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --namespace "$app_namespace" --name "$IRSA_SERVICE_ACCOUNT" \
    --attach-policy-arn "$policy_arn" \
    --override-existing-serviceaccounts --approve
}

tenant_secrets_up() {
  local customer_id="$1"
  local app_namespace="smtp-${customer_id}"
  local endpoint; endpoint="$(shared_rds_endpoint)"
  local pw; pw="$(shared_rds_master_password)"
  local qkey

  log "writing K8s Secrets to ${app_namespace}"
  kubectl -n "$app_namespace" create secret generic db-credentials \
    --from-literal=DATABASE_USER="$SHARED_RDS_MASTER_USER" \
    --from-literal=DATABASE_PASSWORD="$pw" \
    --from-literal=DATABASE_HOST="$endpoint" \
    --from-literal=DATABASE_URL="jdbc:postgresql://${endpoint}:5432/${SHARED_RDS_DATABASE}" \
    --dry-run=client -o yaml | kubectl apply -f -
  if ! kubectl -n "$app_namespace" get secret "$QUARANTINE_API_KEY_SECRET" >/dev/null 2>&1; then
    qkey="$(aws secretsmanager get-random-password --exclude-punctuation --password-length 48 \
            --region "$AWS_REGION" --query RandomPassword --output text)"
    kubectl -n "$app_namespace" create secret generic "$QUARANTINE_API_KEY_SECRET" \
      --from-literal=api-key="$qkey"
  fi
}

tenant_provision_schema() {
  local customer_id="$1"
  local app_namespace="smtp-${customer_id}"
  : "${MANAGEMENT_API_KEY:?MANAGEMENT_API_KEY is required to call /admin/v1/tenants}"

  log "calling management-api to provision tenant_${customer_id} schema"
  cat <<EOF | kubectl apply -f -
apiVersion: batch/v1
kind: Job
metadata:
  name: tenant-provision-${customer_id}
  namespace: ${app_namespace}
spec:
  backoffLimit: 3
  ttlSecondsAfterFinished: 600
  template:
    spec:
      restartPolicy: OnFailure
      containers:
        - name: curl
          image: curlimages/curl:8.10.1
          command: ["/bin/sh", "-c"]
          args:
            - |
              set -e
              curl -fsS -X POST \
                -H "X-API-Key: \$API_KEY" \
                "http://${MANAGEMENT_API_HOST}:${MANAGEMENT_API_PORT}/admin/v1/tenants/${customer_id}"
          env:
            - name: API_KEY
              value: "${MANAGEMENT_API_KEY}"
EOF
  kubectl -n "$app_namespace" wait --for=condition=Complete --timeout=120s "job/tenant-provision-${customer_id}"
}

# Issues the tenant's own management-api key (read-only, scoped to its policy) and stores it
# in the tenant namespace for the proxy. An existing Secret is kept so reruns don't pile up keys.
tenant_policy_key_up() {
  local customer_id="$1"
  local app_namespace="smtp-${customer_id}"
  : "${MANAGEMENT_API_KEY:?MANAGEMENT_API_KEY is required to issue tenant API keys}"
  if kubectl -n "$app_namespace" get secret "$POLICY_API_KEY_SECRET" >/dev/null 2>&1; then
    log "policy API key Secret ${POLICY_API_KEY_SECRET} exists in ${app_namespace} — keeping it"
    return
  fi
  log "issuing a tenant API key for ${customer_id}'s smtp-proxy"
  local port=18080 pf_pid key=""
  kubectl -n "$MANAGEMENT_API_NAMESPACE" port-forward svc/management-api "${port}:${MANAGEMENT_API_PORT}" >/dev/null 2>&1 &
  pf_pid=$!
  for _ in $(seq 1 30); do
    curl -fsS -o /dev/null "http://127.0.0.1:${port}/actuator/health" 2>/dev/null && break
    sleep 1
  done
  # Header from a file descriptor so the admin key never appears in the process list.
  key="$(curl -fsS -X POST -H @<(printf 'X-API-Key: %s\n' "$MANAGEMENT_API_KEY") \
           -H 'Content-Type: application/json' \
           --data "{\"description\":\"smtp-proxy-${customer_id}\"}" \
           "http://127.0.0.1:${port}/admin/v1/tenants/${customer_id}/api-keys" | jq -r '.key')" || key=""
  kill "$pf_pid" 2>/dev/null || true
  [[ -n "$key" && "$key" != "null" ]] || die "could not issue a policy API key for ${customer_id}"
  kubectl -n "$app_namespace" create secret generic "$POLICY_API_KEY_SECRET" --from-literal=api-key="$key"
}

tenant_up() {
  preflight
  : "${CUSTOMER_ID:?CUSTOMER_ID is required (e.g. acme)}"
  local customer_id="$CUSTOMER_ID"

  tenant_irsa_up "$customer_id"
  tenant_secrets_up "$customer_id"
  tenant_provision_schema "$customer_id"
  tenant_policy_key_up "$customer_id"

  cat <<EOF

================================================================================
Tenant ${customer_id} is ready. Install the SMTP proxy with:

  helm upgrade --install smtp-proxy-${customer_id} ${REPO_ROOT}/helm/smtp-proxy \\
    --namespace smtp-${customer_id} \\
    --set customerId=${customer_id} \\
    --set hostname=mail.${customer_id}.example.com \\
    --set smtp.relay.host=<your-upstream-mta> \\
    --set smtp.scan.clamavHost=clamav.${SCAN_NAMESPACE}.svc.cluster.local \\
    --set smtp.scan.clamavPort=3310 \\
    --set smtp.scan.presidioUrl=http://presidio-analyzer.${SCAN_NAMESPACE}.svc.cluster.local:3000 \\
    --set smtp.quarantine.apiUrl=http://quarantine-service.${MANAGEMENT_API_NAMESPACE}.svc.cluster.local:8081 \\
    --set smtp.quarantine.apiKeySecretName=${QUARANTINE_API_KEY_SECRET} \\
    --set smtp.policy.apiUrl=http://${MANAGEMENT_API_HOST}:${MANAGEMENT_API_PORT}/api/v1/policies/${customer_id} \\
    --set smtp.policy.apiKeySecretName=${POLICY_API_KEY_SECRET}
================================================================================
EOF
}

tenant_down() {
  preflight
  : "${CUSTOMER_ID:?CUSTOMER_ID is required}"
  local customer_id="$CUSTOMER_ID"
  local app_namespace="smtp-${customer_id}"
  : "${MANAGEMENT_API_KEY:?MANAGEMENT_API_KEY is required to call /admin/v1/tenants}"

  log "uninstalling helm release smtp-proxy-${customer_id} (if present)"
  helm uninstall -n "$app_namespace" "smtp-proxy-${customer_id}" 2>/dev/null || true

  log "calling management-api to drop tenant_${customer_id} schemas"
  cat <<EOF | kubectl apply -f -
apiVersion: batch/v1
kind: Job
metadata:
  name: tenant-deprovision-${customer_id}
  namespace: ${app_namespace}
spec:
  backoffLimit: 1
  ttlSecondsAfterFinished: 300
  template:
    spec:
      restartPolicy: OnFailure
      containers:
        - name: curl
          image: curlimages/curl:8.10.1
          command: ["/bin/sh", "-c"]
          args:
            - |
              curl -fsS -X DELETE \
                -H "X-API-Key: \$API_KEY" \
                "http://${MANAGEMENT_API_HOST}:${MANAGEMENT_API_PORT}/admin/v1/tenants/${customer_id}" || true
          env:
            - name: API_KEY
              value: "${MANAGEMENT_API_KEY}"
EOF
  kubectl -n "$app_namespace" wait --for=condition=Complete --timeout=60s "job/tenant-deprovision-${customer_id}" || true

  eksctl delete iamserviceaccount --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --namespace "$app_namespace" --name "$IRSA_SERVICE_ACCOUNT" 2>/dev/null || true
  aws iam delete-policy --policy-arn "arn:aws:iam::${ACCOUNT_ID}:policy/$(tenant_irsa_policy_name "$customer_id")" 2>/dev/null || true
  kubectl delete namespace "$app_namespace" --ignore-not-found
}

#--------------------------------------------------------------------
# provisioner-up — automated tenant provisioning (Phase 9b)
#--------------------------------------------------------------------

: "${PROVISIONER_ROLE_NAME:=${CLUSTER_NAME}-tenant-provisioner}"
: "${PROVISIONER_POLICY_NAME:=${CLUSTER_NAME}-tenant-provisioner}"
: "${IMAGE_REGISTRY:=ghcr.io/lehaneya}"
: "${IMAGE_TAG:=latest}"

# Lets management-api create and remove tenants itself (PUT/DELETE
# /admin/v1/tenants/<id>/deployment) instead of tenant-up + tenant-tg-up. Creates the IRSA
# role for the tenant-provisioner Jobs, their RBAC and ConfigMap, and the provisioner key
# Secret. Needs shared-nlb-up first, and management-api in MANAGEMENT_API_NAMESPACE.
provisioner_up() {
  preflight
  local policy_arn="arn:aws:iam::${ACCOUNT_ID}:policy/${PROVISIONER_POLICY_NAME}"
  local doc
  doc="$(AWS_REGION="$AWS_REGION" ACCOUNT_ID="$ACCOUNT_ID" CLUSTER_NAME="$CLUSTER_NAME" \
         SHARED_NLB_NAME="$SHARED_NLB_NAME" \
         envsubst '${AWS_REGION} ${ACCOUNT_ID} ${CLUSTER_NAME} ${SHARED_NLB_NAME}' <"${HERE}/provisioner-policy.json")"
  if aws iam get-policy --policy-arn "$policy_arn" >/dev/null 2>&1; then
    log "updating IAM policy ${PROVISIONER_POLICY_NAME}"
    # Keep at most 5 versions: drop the oldest non-default one first.
    local old
    old="$(aws iam list-policy-versions --policy-arn "$policy_arn" \
             --query 'Versions[?IsDefaultVersion==`false`].VersionId' --output text | awk '{print $NF}')"
    if [[ -n "$old" && "$(aws iam list-policy-versions --policy-arn "$policy_arn" --query 'length(Versions)')" -ge 5 ]]; then
      aws iam delete-policy-version --policy-arn "$policy_arn" --version-id "$old"
    fi
    aws iam create-policy-version --policy-arn "$policy_arn" --policy-document "$doc" --set-as-default >/dev/null
  else
    log "creating IAM policy ${PROVISIONER_POLICY_NAME}"
    aws iam create-policy --policy-name "$PROVISIONER_POLICY_NAME" --policy-document "$doc" >/dev/null
  fi

  kubectl create namespace "$MANAGEMENT_API_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
  log "creating IRSA role ${PROVISIONER_ROLE_NAME}"
  eksctl create iamserviceaccount --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --namespace "$MANAGEMENT_API_NAMESPACE" --name tenant-provisioner \
    --role-name "$PROVISIONER_ROLE_NAME" --role-only \
    --attach-policy-arn "$policy_arn" --approve
  local role_arn="arn:aws:iam::${ACCOUNT_ID}:role/${PROVISIONER_ROLE_NAME}"

  log "applying tenant-provisioner RBAC and ConfigMap in ${MANAGEMENT_API_NAMESPACE}"
  PLATFORM_NAMESPACE="$MANAGEMENT_API_NAMESPACE" PROVISIONER_ROLE_ARN="$role_arn" \
    IMAGE_REGISTRY="$IMAGE_REGISTRY" IMAGE_TAG="$IMAGE_TAG" AWS_REGION="$AWS_REGION" \
    CLUSTER_NAME="$CLUSTER_NAME" SHARED_NLB_NAME="$SHARED_NLB_NAME" SCAN_NAMESPACE="$SCAN_NAMESPACE" \
    QUARANTINE_API_KEY_SECRET="$QUARANTINE_API_KEY_SECRET" MANAGEMENT_API_PORT="$MANAGEMENT_API_PORT" \
    envsubst '${PLATFORM_NAMESPACE} ${PROVISIONER_ROLE_ARN} ${IMAGE_REGISTRY} ${IMAGE_TAG} ${AWS_REGION} ${CLUSTER_NAME} ${SHARED_NLB_NAME} ${SCAN_NAMESPACE} ${QUARANTINE_API_KEY_SECRET} ${MANAGEMENT_API_PORT}' \
    <"${HERE}/tenant-provisioner.yaml" | kubectl apply -f -

  if ! kubectl -n "$MANAGEMENT_API_NAMESPACE" get secret tenant-provisioner >/dev/null 2>&1; then
    log "generating the provisioner key (Secret ${MANAGEMENT_API_NAMESPACE}/tenant-provisioner)"
    kubectl -n "$MANAGEMENT_API_NAMESPACE" create secret generic tenant-provisioner \
      --from-file=provisioner-key=<(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  fi

  cat <<EOF2

================================================================================
Provisioner ready. Give the management-api Deployment in ${MANAGEMENT_API_NAMESPACE}:

  serviceAccountName: management-api
  env:
    PROVISIONING_ENABLED=true
    PROVISIONING_TARGET=EKS
    PROVISIONING_IMAGE=${IMAGE_REGISTRY}/tenant-provisioner:${IMAGE_TAG}
    PROVISIONING_MANAGEMENT_API_URL=http://management-api.${MANAGEMENT_API_NAMESPACE}.svc.cluster.local:${MANAGEMENT_API_PORT}
    PROVISIONING_PORT_BASE=${TENANT_PORT_BASE}
    MANAGEMENT_PROVISIONER_KEY  from Secret tenant-provisioner, key provisioner-key

Then onboard a customer with the operator key:
  PUT /api/v1/customers/<id>             (record + storage)
  PUT /admin/v1/tenants/<id>/deployment  {"hostname":"mail.example.com","relayHost":"mx.example.com"}
  GET /admin/v1/tenants/<id>/deployment  until READY
================================================================================
EOF2
}

provisioner_down() {
  preflight
  local role_arn="arn:aws:iam::${ACCOUNT_ID}:role/${PROVISIONER_ROLE_NAME}"
  PLATFORM_NAMESPACE="$MANAGEMENT_API_NAMESPACE" PROVISIONER_ROLE_ARN="$role_arn" \
    envsubst '${PLATFORM_NAMESPACE} ${PROVISIONER_ROLE_ARN}' <"${HERE}/tenant-provisioner.yaml" \
    | kubectl delete --ignore-not-found -f - || true
  kubectl -n "$MANAGEMENT_API_NAMESPACE" delete secret tenant-provisioner --ignore-not-found || true
  eksctl delete iamserviceaccount --cluster "$CLUSTER_NAME" --region "$AWS_REGION" \
    --namespace "$MANAGEMENT_API_NAMESPACE" --name tenant-provisioner 2>/dev/null || true
  aws iam detach-role-policy --role-name "$PROVISIONER_ROLE_NAME" \
    --policy-arn "arn:aws:iam::${ACCOUNT_ID}:policy/${PROVISIONER_POLICY_NAME}" 2>/dev/null || true
  aws iam delete-role --role-name "$PROVISIONER_ROLE_NAME" 2>/dev/null || true
  local policy_arn="arn:aws:iam::${ACCOUNT_ID}:policy/${PROVISIONER_POLICY_NAME}" v
  for v in $(aws iam list-policy-versions --policy-arn "$policy_arn" \
               --query 'Versions[?IsDefaultVersion==`false`].VersionId' --output text 2>/dev/null); do
    aws iam delete-policy-version --policy-arn "$policy_arn" --version-id "$v" || true
  done
  aws iam delete-policy --policy-arn "$policy_arn" 2>/dev/null || true
  log "provisioner removed (tenants it created are untouched)"
}

platform_down() {
  preflight
  local force="${1:-}"
  if [[ "$force" != "--force" ]]; then
    warn "platform-down deletes EKS, the shared RDS (skip-final-snapshot), the shared S3 bucket, and the master secret."
    warn "Re-run with --force to actually delete: $0 platform-down --force"
    exit 1
  fi
  log "emptying and deleting shared S3 bucket ${S3_BUCKET}"
  if aws s3api head-bucket --bucket "$S3_BUCKET" --region "$AWS_REGION" >/dev/null 2>&1; then
    aws s3 rm "s3://${S3_BUCKET}" --recursive --region "$AWS_REGION" >/dev/null || true
    aws s3api delete-bucket --bucket "$S3_BUCKET" --region "$AWS_REGION" || true
  fi

  log "deleting shared RDS instance ${SHARED_RDS_INSTANCE_ID}"
  aws rds delete-db-instance --db-instance-identifier "$SHARED_RDS_INSTANCE_ID" \
    --skip-final-snapshot --region "$AWS_REGION" >/dev/null 2>&1 || true
  aws rds wait db-instance-deleted --db-instance-identifier "$SHARED_RDS_INSTANCE_ID" --region "$AWS_REGION" 2>/dev/null || true
  aws rds delete-db-subnet-group --db-subnet-group-name "${SHARED_RDS_INSTANCE_ID}-subnets" --region "$AWS_REGION" 2>/dev/null || true

  log "deleting Secrets Manager entry ${SHARED_RDS_SECRET_NAME}"
  aws secretsmanager delete-secret --secret-id "$SHARED_RDS_SECRET_NAME" --region "$AWS_REGION" \
    --force-delete-without-recovery >/dev/null 2>&1 || true

  log "deleting EKS cluster ${CLUSTER_NAME}"
  eksctl delete cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" --wait || true
}

#--------------------------------------------------------------------
# Customer portal on S3 + CloudFront (Phase 9f). The same dist/ the portal image serves on
# lean; here the API is cross-origin, so management-api's PORTAL_CORS_ALLOWED_ORIGINS must
# list the CloudFront (or custom) domain. No EKS needed for these commands.
#--------------------------------------------------------------------
: "${PORTAL_NAME:=al-security-portal}"
# Managed CloudFront policies (stable, documented ids).
CF_CACHE_USE_ORIGIN_HEADERS="83da9c7e-98b4-4e11-a168-04f0df8e2c65"   # UseOriginCacheControlHeaders
CF_CACHE_OPTIMIZED="658327ea-f89d-4fab-a63d-7e88639e58f6"            # CachingOptimized

portal_preflight() {
  for bin in aws jq; do require_bin "$bin"; done
  ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
  [[ -n "$ACCOUNT_ID" ]] || die "aws sts get-caller-identity failed — check AWS credentials"
  : "${PORTAL_BUCKET:=${PORTAL_NAME}-${ACCOUNT_ID}}"
}

# scheme://host of a URL, or nothing.
url_origin() { [[ -n "${1:-}" ]] && sed -E 's#^(https?://[^/]+).*#\1#' <<<"$1"; }

portal_csp_sources() {
  if [[ -n "${PORTAL_CSP_CONNECT_SRC:-}" ]]; then echo "$PORTAL_CSP_CONNECT_SRC"; return; fi
  { url_origin "${PORTAL_OIDC_ISSUER_URI:-}"; url_origin "${PORTAL_OIDC_LOGOUT_URL:-}"; url_origin "${PORTAL_API_BASE_URL:-}"; } \
    | sort -u | paste -sd' ' -
}

portal_distribution_id() {
  aws cloudfront list-distributions \
    --query "DistributionList.Items[?Comment=='${PORTAL_NAME}'].Id | [0]" --output text 2>/dev/null | grep -v '^None$' || true
}

portal_oac_id() {
  aws cloudfront list-origin-access-controls \
    --query "OriginAccessControlList.Items[?Name=='${PORTAL_NAME}'].Id | [0]" --output text 2>/dev/null | grep -v '^None$' || true
}

portal_headers_policy_id() {
  aws cloudfront list-response-headers-policies --type custom \
    --query "ResponseHeadersPolicyList.Items[?ResponseHeadersPolicy.ResponseHeadersPolicyConfig.Name=='${PORTAL_NAME}-headers'].ResponseHeadersPolicy.Id | [0]" \
    --output text 2>/dev/null | grep -v '^None$' || true
}

portal_headers_config() {
  local csp src
  src="$(portal_csp_sources)"
  csp="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; worker-src 'self' blob:; connect-src 'self' ${src}; frame-src 'self' ${src}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
  jq -n --arg name "${PORTAL_NAME}-headers" --arg csp "$csp" '{
    Name: $name,
    Comment: "AL Security portal: the same headers its nginx image sends",
    SecurityHeadersConfig: {
      ContentSecurityPolicy: {Override: true, ContentSecurityPolicy: $csp},
      StrictTransportSecurity: {Override: true, AccessControlMaxAgeSec: 31536000, IncludeSubdomains: true, Preload: false},
      FrameOptions: {Override: true, FrameOption: "DENY"},
      ContentTypeOptions: {Override: true},
      ReferrerPolicy: {Override: true, ReferrerPolicy: "strict-origin-when-cross-origin"}
    },
    CustomHeadersConfig: {Quantity: 1, Items: [
      {Header: "Permissions-Policy", Value: "camera=(), microphone=(), geolocation=(), payment=()", Override: true}
    ]}
  }'
}

portal_up() {
  portal_preflight
  [[ -n "${PORTAL_OIDC_ISSUER_URI:-}" ]] || warn "PORTAL_OIDC_ISSUER_URI not set: the CSP won't allow the IdP until portal-up is re-run with it"

  if ! aws s3api head-bucket --bucket "$PORTAL_BUCKET" 2>/dev/null; then
    log "creating private bucket ${PORTAL_BUCKET}"
    if [[ "$AWS_REGION" == "us-east-1" ]]; then
      aws s3api create-bucket --bucket "$PORTAL_BUCKET" --region "$AWS_REGION" >/dev/null
    else
      aws s3api create-bucket --bucket "$PORTAL_BUCKET" --region "$AWS_REGION" \
        --create-bucket-configuration "LocationConstraint=${AWS_REGION}" >/dev/null
    fi
  fi
  aws s3api put-public-access-block --bucket "$PORTAL_BUCKET" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api put-bucket-encryption --bucket "$PORTAL_BUCKET" --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  aws s3api put-bucket-ownership-controls --bucket "$PORTAL_BUCKET" \
    --ownership-controls '{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}'

  local oac; oac="$(portal_oac_id)"
  if [[ -z "$oac" ]]; then
    log "creating origin access control ${PORTAL_NAME}"
    oac="$(aws cloudfront create-origin-access-control --origin-access-control-config \
      "Name=${PORTAL_NAME},SigningProtocol=sigv4,SigningBehavior=always,OriginAccessControlOriginType=s3" \
      --query OriginAccessControl.Id --output text)"
  fi

  local hp etag; hp="$(portal_headers_policy_id)"
  if [[ -z "$hp" ]]; then
    log "creating response-headers policy ${PORTAL_NAME}-headers"
    hp="$(aws cloudfront create-response-headers-policy \
      --response-headers-policy-config "$(portal_headers_config)" --query ResponseHeadersPolicy.Id --output text)"
  else
    log "updating response-headers policy ${PORTAL_NAME}-headers (CSP sources: $(portal_csp_sources))"
    etag="$(aws cloudfront get-response-headers-policy --id "$hp" --query ETag --output text)"
    aws cloudfront update-response-headers-policy --id "$hp" --if-match "$etag" \
      --response-headers-policy-config "$(portal_headers_config)" >/dev/null
  fi

  local dist; dist="$(portal_distribution_id)"
  if [[ -z "$dist" ]]; then
    local aliases='{"Quantity":0}' cert='{"CloudFrontDefaultCertificate":true}'
    if [[ -n "${PORTAL_DOMAIN:-}" ]]; then
      [[ -n "${PORTAL_ACM_CERT_ARN:-}" ]] || die "PORTAL_DOMAIN needs PORTAL_ACM_CERT_ARN (an ACM certificate in us-east-1)"
      aliases="$(jq -nc --arg d "$PORTAL_DOMAIN" '{Quantity:1, Items:[$d]}')"
      cert="$(jq -nc --arg a "$PORTAL_ACM_CERT_ARN" '{ACMCertificateArn:$a, SSLSupportMethod:"sni-only", MinimumProtocolVersion:"TLSv1.2_2021"}')"
    fi
    log "creating CloudFront distribution (takes a few minutes to deploy)"
    local cfg
    cfg="$(jq -n --arg ref "${PORTAL_NAME}-$(date +%s)" --arg name "$PORTAL_NAME" \
      --arg origin "${PORTAL_BUCKET}.s3.${AWS_REGION}.amazonaws.com" --arg oac "$oac" --arg hp "$hp" \
      --arg cacheDefault "$CF_CACHE_USE_ORIGIN_HEADERS" --arg cacheAssets "$CF_CACHE_OPTIMIZED" \
      --argjson aliases "$aliases" --argjson cert "$cert" '{
      CallerReference: $ref, Comment: $name, Enabled: true, DefaultRootObject: "index.html",
      HttpVersion: "http2and3", IsIPV6Enabled: true, PriceClass: "PriceClass_100",
      Aliases: $aliases, ViewerCertificate: $cert,
      Origins: {Quantity: 1, Items: [{Id: "s3", DomainName: $origin, OriginAccessControlId: $oac,
        S3OriginConfig: {OriginAccessIdentity: ""}}]},
      DefaultCacheBehavior: {TargetOriginId: "s3", ViewerProtocolPolicy: "redirect-to-https", Compress: true,
        AllowedMethods: {Quantity: 2, Items: ["GET", "HEAD"], CachedMethods: {Quantity: 2, Items: ["GET", "HEAD"]}},
        CachePolicyId: $cacheDefault, ResponseHeadersPolicyId: $hp},
      CacheBehaviors: {Quantity: 1, Items: [{PathPattern: "/assets/*", TargetOriginId: "s3",
        ViewerProtocolPolicy: "redirect-to-https", Compress: true,
        AllowedMethods: {Quantity: 2, Items: ["GET", "HEAD"], CachedMethods: {Quantity: 2, Items: ["GET", "HEAD"]}},
        CachePolicyId: $cacheAssets, ResponseHeadersPolicyId: $hp}]},
      CustomErrorResponses: {Quantity: 2, Items: [
        {ErrorCode: 403, ResponsePagePath: "/index.html", ResponseCode: "200", ErrorCachingMinTTL: 0},
        {ErrorCode: 404, ResponsePagePath: "/index.html", ResponseCode: "200", ErrorCachingMinTTL: 0}]}
    }')"
    dist="$(aws cloudfront create-distribution --distribution-config "$cfg" --query Distribution.Id --output text)"
  else
    log "distribution ${dist} already exists"
  fi

  # Only this distribution may read the bucket.
  local policy
  policy="$(jq -nc --arg b "$PORTAL_BUCKET" --arg arn "arn:aws:cloudfront::${ACCOUNT_ID}:distribution/${dist}" '{
    Version: "2012-10-17",
    Statement: [{Sid: "CloudFrontRead", Effect: "Allow", Principal: {Service: "cloudfront.amazonaws.com"},
      Action: "s3:GetObject", Resource: ("arn:aws:s3:::" + $b + "/*"),
      Condition: {StringEquals: {"AWS:SourceArn": $arn}}}]}')"
  aws s3api put-bucket-policy --bucket "$PORTAL_BUCKET" --policy "$policy"

  local domain; domain="$(aws cloudfront get-distribution --id "$dist" --query Distribution.DomainName --output text)"
  cat <<EOF2
================================================================================
 Portal hosting ready: distribution ${dist}, https://${PORTAL_DOMAIN:-${domain}}/
 (${PORTAL_DOMAIN:+CNAME ${PORTAL_DOMAIN} -> ${domain}; }bucket ${PORTAL_BUCKET})

 Next:
  1. management-api: add https://${PORTAL_DOMAIN:-${domain}} to PORTAL_CORS_ALLOWED_ORIGINS.
  2. Cognito app client: callback https://${PORTAL_DOMAIN:-${domain}}/auth/callback,
     sign-out https://${PORTAL_DOMAIN:-${domain}}/.
  3. PORTAL_API_BASE_URL=https://<management-api host> PORTAL_OIDC_ISSUER_URI=… \\
     PORTAL_OIDC_CLIENT_ID=… $0 portal-deploy
================================================================================
EOF2
}

# Uploads dist/ (built by CI or `npm run build`) plus a config.json for this environment.
portal_deploy() {
  portal_preflight
  local dist_dir="${PORTAL_DIST:-${REPO_ROOT}/portal/dist}"
  [[ -f "${dist_dir}/index.html" ]] || die "no ${dist_dir}/index.html — run (cd portal && npm ci && npm run build) first"
  : "${PORTAL_API_BASE_URL:?PORTAL_API_BASE_URL is required: the public https URL of management-api (cross-origin)}"
  [[ "$PORTAL_API_BASE_URL" =~ ^https?://[^/]+ ]] || die "PORTAL_API_BASE_URL must be an absolute http(s) URL"
  local dist; dist="$(portal_distribution_id)"
  [[ -n "$dist" ]] || die "no portal distribution — run '$0 portal-up' first"
  local host="${PORTAL_DOMAIN:-$(aws cloudfront get-distribution --id "$dist" --query Distribution.DomainName --output text)}"

  local cfg; cfg="$(mktemp)"
  jq -n --arg api "$PORTAL_API_BASE_URL" --arg brand "${PORTAL_BRAND_NAME:-AL Security}" \
    --arg iss "${PORTAL_OIDC_ISSUER_URI:-}" --arg cid "${PORTAL_OIDC_CLIENT_ID:-}" \
    --arg logout "${PORTAL_OIDC_LOGOUT_URL:-}" --arg base "https://${host}" '{
      apiBaseUrl: $api, brandName: $brand,
      oidc: {authority: $iss, clientId: $cid, scope: "openid email profile", logoutUrl: $logout,
             redirectUri: ($base + "/auth/callback"), postLogoutRedirectUri: ($base + "/")}}' >"$cfg"

  log "uploading ${dist_dir} to s3://${PORTAL_BUCKET}"
  # Hashed assets: cached for a year. Old ones stay, so open tabs can still load their chunks.
  aws s3 sync "${dist_dir}/assets" "s3://${PORTAL_BUCKET}/assets" --only-show-errors \
    --cache-control "public, max-age=31536000, immutable"
  # Everything else (index.html, icons): revalidated on every load.
  aws s3 sync "$dist_dir" "s3://${PORTAL_BUCKET}" --only-show-errors --exclude "assets/*" \
    --exclude "config.json" --cache-control "no-cache"
  aws s3 cp "$cfg" "s3://${PORTAL_BUCKET}/config.json" --only-show-errors \
    --content-type application/json --cache-control "no-cache"
  rm -f "$cfg"
  aws cloudfront create-invalidation --distribution-id "$dist" --paths "/index.html" "/config.json" "/" \
    --query Invalidation.Id --output text >/dev/null
  log "deployed: https://${host}/"
}

portal_down() {
  portal_preflight
  [[ "${1:-}" == "--force" ]] || die "portal-down deletes the portal's distribution and bucket; re-run with --force"
  local dist etag; dist="$(portal_distribution_id)"
  if [[ -n "$dist" ]]; then
    etag="$(aws cloudfront get-distribution-config --id "$dist" --query ETag --output text)"
    local cfg; cfg="$(aws cloudfront get-distribution-config --id "$dist" --query DistributionConfig | jq '.Enabled=false')"
    if [[ "$(jq -r .Enabled <<<"$(aws cloudfront get-distribution-config --id "$dist" --query DistributionConfig)")" == "true" ]]; then
      log "disabling distribution ${dist}"
      aws cloudfront update-distribution --id "$dist" --if-match "$etag" --distribution-config "$cfg" >/dev/null
    fi
    log "waiting for ${dist} to finish deploying (can take 15 minutes)"
    aws cloudfront wait distribution-deployed --id "$dist"
    etag="$(aws cloudfront get-distribution-config --id "$dist" --query ETag --output text)"
    aws cloudfront delete-distribution --id "$dist" --if-match "$etag"
  fi
  local hp; hp="$(portal_headers_policy_id)"
  if [[ -n "$hp" ]]; then
    etag="$(aws cloudfront get-response-headers-policy --id "$hp" --query ETag --output text)"
    aws cloudfront delete-response-headers-policy --id "$hp" --if-match "$etag"
  fi
  local oac; oac="$(portal_oac_id)"
  if [[ -n "$oac" ]]; then
    etag="$(aws cloudfront get-origin-access-control --id "$oac" --query ETag --output text)"
    aws cloudfront delete-origin-access-control --id "$oac" --if-match "$etag"
  fi
  if aws s3api head-bucket --bucket "$PORTAL_BUCKET" 2>/dev/null; then
    log "deleting bucket ${PORTAL_BUCKET}"
    aws s3 rb "s3://${PORTAL_BUCKET}" --force >/dev/null
  fi
  log "portal hosting removed"
}

status() {
  preflight
  printf '\nEKS cluster:\n'
  eksctl get cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" 2>/dev/null || echo "  (not found)"
  printf '\nShared RDS instance:\n'
  aws rds describe-db-instances --db-instance-identifier "$SHARED_RDS_INSTANCE_ID" --region "$AWS_REGION" \
    --query 'DBInstances[0].{Status:DBInstanceStatus,Endpoint:Endpoint.Address,Class:DBInstanceClass}' \
    --output table 2>/dev/null || echo "  (not found)"
  printf '\nShared S3 bucket:\n'
  aws s3api head-bucket --bucket "$S3_BUCKET" --region "$AWS_REGION" >/dev/null 2>&1 \
    && echo "  ${S3_BUCKET} OK" || echo "  (not found)"
  if aws eks describe-cluster --name "$CLUSTER_NAME" --region "$AWS_REGION" >/dev/null 2>&1; then
    aws eks update-kubeconfig --name "$CLUSTER_NAME" --region "$AWS_REGION" >/dev/null
    printf '\ncert-manager:\n'
    kubectl -n cert-manager get deploy 2>/dev/null || echo "  (not installed)"
    printf '\nscanning namespace:\n'
    kubectl -n "$SCAN_NAMESPACE" get pods 2>/dev/null || echo "  (no namespace)"
    printf '\nsmtp-* tenant namespaces:\n'
    kubectl get ns -l 'kubernetes.io/metadata.name' --field-selector 'metadata.name!=smtp-system' 2>/dev/null \
      | grep -E '^smtp-' || echo "  (none)"
  fi
}

cmd="${1:-}"; shift || true
case "$cmd" in
  platform-up)    platform_up "$@" ;;
  platform-down)  platform_down "$@" ;;
  tenant-up)      tenant_up "$@" ;;
  tenant-down)    tenant_down "$@" ;;
  shared-nlb-up)  shared_nlb_up "$@" ;;
  shared-nlb-down) shared_nlb_down "$@" ;;
  tenant-tg-up)   tenant_tg_up "$@" ;;
  tenant-tg-down) tenant_tg_down "$@" ;;
  provisioner-up)   provisioner_up "$@" ;;
  provisioner-down) provisioner_down "$@" ;;
  portal-up)      portal_up "$@" ;;
  portal-deploy)  portal_deploy "$@" ;;
  portal-down)    portal_down "$@" ;;
  status)         status "$@" ;;
  *)
    cat <<EOF >&2
usage: $0 <command>

Commands:
  platform-up           Provision EKS, shared RDS, shared S3, cert-manager, scanning.
                        Requires: LE_EMAIL.
  platform-down --force Tear down everything (use with care).

  tenant-up             Onboard a customer. Requires: CUSTOMER_ID, MANAGEMENT_API_KEY.
  tenant-down           Offboard a customer. Requires: CUSTOMER_ID, MANAGEMENT_API_KEY.

  shared-nlb-up         Install AWS Load Balancer Controller and provision the
                        single cluster-level NLB used by all tenants. (Cost
                        optimization #4 — replaces per-tenant NLBs.)
  shared-nlb-down       Delete the shared NLB and its listeners.

  tenant-tg-up          Create the per-tenant target groups + NLB listeners and
                        print the helm --set values that bind the chart's pods.
                        Requires: CUSTOMER_ID. Run after tenant-up.
  tenant-tg-down        Remove the per-tenant target groups + NLB listeners.

  provisioner-up        Automated provisioning (Phase 9b): IRSA role, RBAC and
                        ConfigMap for the tenant-provisioner Jobs, so management-api
                        creates tenants itself (replaces tenant-up + tenant-tg-up).
                        Requires shared-nlb-up. Optional: IMAGE_REGISTRY, IMAGE_TAG.
  provisioner-down      Remove it again (tenants it created stay).

  portal-up             Customer portal hosting (Phase 9f): private S3 bucket, CloudFront
                        with Origin Access Control, SPA fallback and security headers.
                        Optional: PORTAL_DOMAIN + PORTAL_ACM_CERT_ARN (us-east-1),
                        PORTAL_OIDC_ISSUER_URI / PORTAL_OIDC_LOGOUT_URL / PORTAL_API_BASE_URL
                        (their origins go into the CSP). Re-run to update the headers.
  portal-deploy         Upload portal/dist (or PORTAL_DIST) and its config.json, then
                        invalidate. Requires: PORTAL_API_BASE_URL; PORTAL_OIDC_ISSUER_URI,
                        PORTAL_OIDC_CLIENT_ID for sign-in.
  portal-down --force   Delete the distribution, policies and bucket.

  status                Show current state of platform + tenants.
EOF
    exit 1
    ;;
esac
