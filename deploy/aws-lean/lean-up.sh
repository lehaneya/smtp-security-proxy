#!/usr/bin/env bash
# Lean single-node AWS deployment for the pre-revenue stage.
#
# One Graviton EC2 instance (default t4g.large) runs k3s with the whole stack:
# smtp-proxy (Helm chart), management-api, quarantine-service, ClamAV, Presidio
# and Postgres. No EKS, NAT Gateway, NLB or RDS: about $58/mo while running and
# about $8/mo while stopped. See docs/guides/deploy-lean.md and docs/costing.md (Tier 0).
#
#   up        create/refresh the AWS resources (idempotent)
#   deploy    ship manifests + Helm chart to the instance and apply them
#   stop      stop the instance (demo mode; EBS + EIP still bill)
#   start     start a stopped instance
#   status    show instance, EIP, bucket and budget state
#   shell     open an SSM Session Manager shell (no SSH port is open)
#   rdns      set reverse DNS on the Elastic IP (needs a matching A record first)
#   down      terminate the instance and delete everything except the S3 bucket
#             (add --purge to also empty and delete the bucket)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../.." && pwd)"

# Optional local settings file (gitignored). See lean.env.example.
: "${LEAN_ENV_FILE:=${HERE}/lean.env}"
if [[ -f "$LEAN_ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$LEAN_ENV_FILE"
fi

: "${AWS_REGION:=us-east-1}"
: "${LEAN_NAME:=smtp-proxy-lean}"
: "${INSTANCE_TYPE:=t4g.large}"
: "${ROOT_VOLUME_GB:=40}"
: "${SSM_PREFIX:=/smtp-proxy/lean}"
: "${SNAPSHOT_RETAIN:=7}"
: "${BUDGET_LIMIT_USD:=60}"
: "${BUDGET_FORECAST_USD:=40}"
: "${BUDGET_EMAIL:=}"
## Set to a subnet ID to avoid the default VPC. It must be a public subnet.
: "${SUBNET_ID:=}"

ACCOUNT_ID=""
S3_BUCKET=""

log()  { printf '\033[1;34m[lean-up]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[lean-up]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[lean-up]\033[0m %s\n' "$*" >&2; exit 1; }

require_bin() { command -v "$1" >/dev/null 2>&1 || die "missing required binary: $1"; }

awsr() { aws --region "$AWS_REGION" "$@"; }

preflight() {
  for bin in aws jq tar openssl; do require_bin "$bin"; done
  ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text 2>/dev/null || true)"
  [[ -n "$ACCOUNT_ID" ]] || die "aws sts get-caller-identity failed — check AWS credentials"
  : "${S3_BUCKET:=${LEAN_NAME}-${ACCOUNT_ID}}"
  log "account=${ACCOUNT_ID} region=${AWS_REGION} name=${LEAN_NAME} type=${INSTANCE_TYPE}"
}

# Graviton families end in "g" (t4g, m7g, c7g, ...) or contain "g" before a suffix (m7gd).
instance_arch() {
  if [[ "${INSTANCE_TYPE%%.*}" =~ ^[a-z]+[0-9]+g[a-z]*$ ]]; then echo arm64; else echo x86_64; fi
}

#--------------------------------------------------------------------
# Networking: default VPC public subnet + one tight security group
#--------------------------------------------------------------------

resolve_subnet() {
  if [[ -n "$SUBNET_ID" ]]; then
    echo "$SUBNET_ID"; return
  fi
  local subnet
  subnet="$(awsr ec2 describe-subnets --filters Name=default-for-az,Values=true \
            --query 'sort_by(Subnets,&AvailabilityZone)[0].SubnetId' --output text)"
  [[ -n "$subnet" && "$subnet" != "None" ]] \
    || die "no default VPC subnet found in ${AWS_REGION}. Create a public subnet and set SUBNET_ID."
  echo "$subnet"
}

subnet_vpc() {
  awsr ec2 describe-subnets --subnet-ids "$1" --query 'Subnets[0].VpcId' --output text
}

security_group_id() {
  local vpc_id="$1"
  awsr ec2 describe-security-groups \
    --filters "Name=vpc-id,Values=$vpc_id" "Name=group-name,Values=${LEAN_NAME}" \
    --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || true
}

security_group_up() {
  local vpc_id="$1" sg_id
  sg_id="$(security_group_id "$vpc_id")"
  if [[ -z "$sg_id" || "$sg_id" == "None" ]]; then
    log "creating security group ${LEAN_NAME} (inbound 25, 587, 80 only; admin via SSM)" >&2
    sg_id="$(awsr ec2 create-security-group --group-name "$LEAN_NAME" \
             --description "smtp-proxy lean: SMTP + ACME only" --vpc-id "$vpc_id" \
             --tag-specifications "ResourceType=security-group,Tags=[{Key=project,Value=smtp-mail-proxy},{Key=Name,Value=${LEAN_NAME}}]" \
             --query GroupId --output text)"
    # 25 = inbound MX, 587 = submission, 80 = Let's Encrypt HTTP-01 challenge.
    for port in 25 587 80; do
      awsr ec2 authorize-security-group-ingress --group-id "$sg_id" \
        --protocol tcp --port "$port" --cidr 0.0.0.0/0 >/dev/null
    done
  else
    log "security group ${LEAN_NAME} already exists (${sg_id})" >&2
  fi
  # 443 = the portal (Phase 9f), only when one is configured. Also added to existing groups.
  if [[ -n "${PORTAL_HOSTNAME:-}" ]]; then
    awsr ec2 authorize-security-group-ingress --group-id "$sg_id" \
      --protocol tcp --port 443 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
  fi
  echo "$sg_id"
}

#--------------------------------------------------------------------
# IAM: instance role scoped to this bucket + this SSM prefix
#--------------------------------------------------------------------

iam_up() {
  local role="${LEAN_NAME}-node"
  if ! aws iam get-role --role-name "$role" >/dev/null 2>&1; then
    log "creating IAM role ${role}"
    aws iam create-role --role-name "$role" \
      --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' \
      --tags Key=project,Value=smtp-mail-proxy >/dev/null
    aws iam attach-role-policy --role-name "$role" \
      --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
  fi
  log "updating inline policy on ${role} (bucket=${S3_BUCKET}, params=${SSM_PREFIX}/*)"
  export S3_BUCKET SSM_PREFIX AWS_REGION ACCOUNT_ID
  # shellcheck disable=SC2016  # literal var names: envsubst's allow-list
  envsubst '${S3_BUCKET} ${SSM_PREFIX} ${AWS_REGION} ${ACCOUNT_ID}' <"${HERE}/node-policy.json" \
    >"${TMPDIR:-/tmp}/${LEAN_NAME}-node-policy.json"
  aws iam put-role-policy --role-name "$role" --policy-name "${LEAN_NAME}-node" \
    --policy-document "file://${TMPDIR:-/tmp}/${LEAN_NAME}-node-policy.json"
  rm -f "${TMPDIR:-/tmp}/${LEAN_NAME}-node-policy.json"

  if ! aws iam get-instance-profile --instance-profile-name "$role" >/dev/null 2>&1; then
    log "creating instance profile ${role}"
    aws iam create-instance-profile --instance-profile-name "$role" >/dev/null
    aws iam add-role-to-instance-profile --instance-profile-name "$role" --role-name "$role"
    # New instance profiles take a few seconds to become usable by RunInstances.
    sleep 15
  fi
}

#--------------------------------------------------------------------
# S3: quarantine objects, pg_dump backups, deploy bundles
#--------------------------------------------------------------------

s3_up() {
  if awsr s3api head-bucket --bucket "$S3_BUCKET" >/dev/null 2>&1; then
    log "S3 bucket ${S3_BUCKET} already exists"
  else
    log "creating S3 bucket ${S3_BUCKET}"
    if [[ "$AWS_REGION" == "us-east-1" ]]; then
      awsr s3api create-bucket --bucket "$S3_BUCKET" >/dev/null
    else
      awsr s3api create-bucket --bucket "$S3_BUCKET" \
        --create-bucket-configuration "LocationConstraint=$AWS_REGION" >/dev/null
    fi
  fi
  awsr s3api put-public-access-block --bucket "$S3_BUCKET" \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true >/dev/null
  awsr s3api put-bucket-encryption --bucket "$S3_BUCKET" --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true}]}' >/dev/null
  awsr s3api put-bucket-versioning --bucket "$S3_BUCKET" --versioning-configuration Status=Enabled >/dev/null
  # Quarantine retention is enforced by quarantine-service. These rules only stop
  # old object versions, backups and deploy bundles from accumulating forever.
  awsr s3api put-bucket-lifecycle-configuration --bucket "$S3_BUCKET" --lifecycle-configuration '{
    "Rules": [
      {"ID":"expire-noncurrent","Status":"Enabled","Filter":{},
       "NoncurrentVersionExpiration":{"NoncurrentDays":7},
       "AbortIncompleteMultipartUpload":{"DaysAfterInitiation":2}},
      {"ID":"expire-backups","Status":"Enabled","Filter":{"Prefix":"backups/"},
       "Expiration":{"Days":30}},
      {"ID":"expire-deploy-bundles","Status":"Enabled","Filter":{"Prefix":"deploy/"},
       "Expiration":{"Days":14}}
    ]}' >/dev/null
}

#--------------------------------------------------------------------
# Secrets: SSM Parameter Store SecureString (standard tier = free)
#--------------------------------------------------------------------

ssm_secret_up() {
  local name="${SSM_PREFIX}/$1"
  if awsr ssm get-parameter --name "$name" >/dev/null 2>&1; then
    log "SSM parameter ${name} already exists"
  else
    log "generating SSM SecureString ${name}"
    awsr ssm put-parameter --name "$name" --type SecureString --tier Standard \
      --value "$(openssl rand -hex 24)" >/dev/null
  fi
}

secrets_up() {
  ssm_secret_up db-password
  ssm_secret_up management-api-key
  ssm_secret_up quarantine-api-key
  ssm_secret_up policy-reader-key   # quarantine-service → management-api, read-only (Phase 8d)
  ssm_secret_up provisioner-key     # tenant-provisioner Jobs → management-api, issue tenant keys (9b)
  # LLM provider keys for ai-gateway (10a) are yours, not generated: put them yourself, e.g.
  #   aws ssm put-parameter --type SecureString --name "${SSM_PREFIX}/ai-anthropic-api-key" --value …
}

#--------------------------------------------------------------------
# Instance + Elastic IP
#--------------------------------------------------------------------

instance_id() {
  awsr ec2 describe-instances \
    --filters "Name=tag:Name,Values=${LEAN_NAME}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[0].Instances[0].InstanceId' --output text 2>/dev/null | sed 's/^None$//'
}

eip_allocation_id() {
  awsr ec2 describe-addresses --filters "Name=tag:Name,Values=${LEAN_NAME}" \
    --query 'Addresses[0].AllocationId' --output text 2>/dev/null | sed 's/^None$//'
}

eip_public_ip() {
  awsr ec2 describe-addresses --filters "Name=tag:Name,Values=${LEAN_NAME}" \
    --query 'Addresses[0].PublicIp' --output text 2>/dev/null | sed 's/^None$//'
}

instance_up() {
  local subnet="$1" sg_id="$2" iid ami arch
  iid="$(instance_id)"
  if [[ -n "$iid" ]]; then
    log "instance ${LEAN_NAME} already exists (${iid})"
  else
    arch="$(instance_arch)"
    ami="$(awsr ssm get-parameter \
           --name "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${arch}" \
           --query Parameter.Value --output text)"
    log "launching ${INSTANCE_TYPE} (${arch}, ${ami}) in ${subnet}"
    iid="$(awsr ec2 run-instances --image-id "$ami" --instance-type "$INSTANCE_TYPE" \
           --subnet-id "$subnet" --security-group-ids "$sg_id" \
           --iam-instance-profile "Name=${LEAN_NAME}-node" \
           --associate-public-ip-address \
           --metadata-options 'HttpTokens=required,HttpPutResponseHopLimit=2,HttpEndpoint=enabled' \
           --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${ROOT_VOLUME_GB},\"VolumeType\":\"gp3\",\"Encrypted\":true,\"DeleteOnTermination\":true}}]" \
           --user-data "file://${HERE}/user-data.sh" \
           --tag-specifications \
             "ResourceType=instance,Tags=[{Key=Name,Value=${LEAN_NAME}},{Key=project,Value=smtp-mail-proxy}]" \
             "ResourceType=volume,Tags=[{Key=Name,Value=${LEAN_NAME}},{Key=project,Value=smtp-mail-proxy},{Key=Backup,Value=${LEAN_NAME}}]" \
           --query 'Instances[0].InstanceId' --output text)"
    log "waiting for ${iid} to be running"
    awsr ec2 wait instance-running --instance-ids "$iid"
  fi

  local alloc; alloc="$(eip_allocation_id)"
  if [[ -z "$alloc" ]]; then
    log "allocating Elastic IP"
    alloc="$(awsr ec2 allocate-address --domain vpc \
             --tag-specifications "ResourceType=elastic-ip,Tags=[{Key=Name,Value=${LEAN_NAME}},{Key=project,Value=smtp-mail-proxy}]" \
             --query AllocationId --output text)"
  fi
  local state; state="$(awsr ec2 describe-instances --instance-ids "$iid" \
                        --query 'Reservations[0].Instances[0].State.Name' --output text)"
  if [[ "$state" == "running" ]]; then
    awsr ec2 associate-address --allocation-id "$alloc" --instance-id "$iid" --allow-reassociation >/dev/null
  fi
}

#--------------------------------------------------------------------
# Backups: daily EBS snapshots via Data Lifecycle Manager
#--------------------------------------------------------------------

dlm_up() {
  local existing
  existing="$(awsr dlm get-lifecycle-policies --target-tags "Backup=${LEAN_NAME}" \
              --query 'Policies[0].PolicyId' --output text 2>/dev/null || true)"
  if [[ -n "$existing" && "$existing" != "None" ]]; then
    log "DLM snapshot policy already exists (${existing})"
    return
  fi
  log "creating DLM daily snapshot policy (keep ${SNAPSHOT_RETAIN})"
  awsr dlm create-default-role --resource-type snapshot >/dev/null 2>&1 || true
  local role_arn="arn:aws:iam::${ACCOUNT_ID}:role/AWSDataLifecycleManagerDefaultRole"
  awsr dlm create-lifecycle-policy --execution-role-arn "$role_arn" \
    --description "${LEAN_NAME} daily root volume snapshots" --state ENABLED \
    --policy-details "{
      \"ResourceTypes\":[\"VOLUME\"],
      \"TargetTags\":[{\"Key\":\"Backup\",\"Value\":\"${LEAN_NAME}\"}],
      \"Schedules\":[{\"Name\":\"daily\",\"CopyTags\":true,
        \"CreateRule\":{\"Interval\":24,\"IntervalUnit\":\"HOURS\",\"Times\":[\"06:00\"]},
        \"RetainRule\":{\"Count\":${SNAPSHOT_RETAIN}}}]}" >/dev/null
}

#--------------------------------------------------------------------
# Cost guardrail: AWS Budget with email alerts (budgets are free)
#--------------------------------------------------------------------

budget_up() {
  if [[ -z "$BUDGET_EMAIL" ]]; then
    warn "BUDGET_EMAIL not set — skipping the AWS Budget alert. Strongly recommended: set it and re-run 'up'."
    return
  fi
  local name="${LEAN_NAME}-monthly"
  if aws budgets describe-budget --account-id "$ACCOUNT_ID" --budget-name "$name" >/dev/null 2>&1; then
    log "AWS Budget ${name} already exists"
    return
  fi
  log "creating AWS Budget ${name}: alert at \$${BUDGET_LIMIT_USD} actual / \$${BUDGET_FORECAST_USD} forecast → ${BUDGET_EMAIL}"
  aws budgets create-budget --account-id "$ACCOUNT_ID" \
    --budget "{\"BudgetName\":\"${name}\",\"BudgetType\":\"COST\",\"TimeUnit\":\"MONTHLY\",
               \"BudgetLimit\":{\"Amount\":\"${BUDGET_LIMIT_USD}\",\"Unit\":\"USD\"}}" \
    --notifications-with-subscribers "[
      {\"Notification\":{\"NotificationType\":\"ACTUAL\",\"ComparisonOperator\":\"GREATER_THAN\",
        \"Threshold\":100,\"ThresholdType\":\"PERCENTAGE\"},
       \"Subscribers\":[{\"SubscriptionType\":\"EMAIL\",\"Address\":\"${BUDGET_EMAIL}\"}]},
      {\"Notification\":{\"NotificationType\":\"FORECASTED\",\"ComparisonOperator\":\"GREATER_THAN\",
        \"Threshold\":${BUDGET_FORECAST_USD},\"ThresholdType\":\"ABSOLUTE_VALUE\"},
       \"Subscribers\":[{\"SubscriptionType\":\"EMAIL\",\"Address\":\"${BUDGET_EMAIL}\"}]}]"
}

#--------------------------------------------------------------------
# Commands
#--------------------------------------------------------------------

cmd_up() {
  preflight
  require_bin envsubst
  local subnet vpc_id sg_id
  subnet="$(resolve_subnet)"
  vpc_id="$(subnet_vpc "$subnet")"
  s3_up
  secrets_up
  iam_up
  sg_id="$(security_group_up "$vpc_id")"
  instance_up "$subnet" "$sg_id"
  dlm_up
  budget_up

  cat <<EOF

================================================================================
Lean infrastructure is up.

  Instance:      $(instance_id)  (${INSTANCE_TYPE})
  Elastic IP:    $(eip_public_ip)
  S3 bucket:     ${S3_BUCKET}
  Secrets:       SSM Parameter Store ${SSM_PREFIX}/*

First boot installs k3s, helm and cert-manager (about 3–5 minutes).

Next steps:
  1. DNS: point an A record (e.g. mail.example.com) at $(eip_public_ip).
  2. Reverse DNS + port-25 unblock: $0 rdns mail.example.com, then submit the
     AWS "Request to remove email sending limitations" form.
  3. Deploy: fill in ${HERE}/lean.env (copy lean.env.example), then
     $0 deploy
================================================================================
EOF
}

bundle_and_upload() {
  local key work
  key="deploy/bundle-$(date -u +%Y%m%dT%H%M%SZ).tgz"
  work="$(mktemp -d)"
  mkdir -p "$work/bundle"
  cp -R "${HERE}/k8s" "${HERE}/host" "${HERE}/values-lean.yaml" "${HERE}/cluster-issuer-lean.yaml" \
        "${HERE}/policy-default.yaml" "$work/bundle/"
  cp -R "${REPO_ROOT}/helm/smtp-proxy" "$work/bundle/chart"
  cp -R "${REPO_ROOT}/helm/portal" "$work/bundle/portal-chart"
  if [[ -n "${POLICY_FILE:-}" ]]; then
    [[ -f "$POLICY_FILE" ]] || die "POLICY_FILE=${POLICY_FILE} does not exist"
    cp "$POLICY_FILE" "$work/bundle/policy.yaml"
  fi
  # Non-secret settings only. Secrets stay in SSM and are read on the host.
  cat >"$work/bundle/lean.env" <<EOF
AWS_REGION=${AWS_REGION}
S3_BUCKET=${S3_BUCKET}
SSM_PREFIX=${SSM_PREFIX}
NAMESPACE=${NAMESPACE}
CUSTOMER_ID=${CUSTOMER_ID}
MAIL_HOSTNAME=${MAIL_HOSTNAME}
RELAY_HOST=${RELAY_HOST}
RELAY_PORT=${RELAY_PORT}
LE_EMAIL=${LE_EMAIL}
IMAGE_REGISTRY=${IMAGE_REGISTRY}
IMAGE_TAG=${IMAGE_TAG}
GHCR_USER=${GHCR_USER:-}
TLS_ENABLED=${TLS_ENABLED}
PORTAL_HOSTNAME=${PORTAL_HOSTNAME:-}
PORTAL_OIDC_ISSUER_URI=${PORTAL_OIDC_ISSUER_URI:-}
PORTAL_OIDC_CLIENT_ID=${PORTAL_OIDC_CLIENT_ID:-}
PORTAL_OIDC_LOGOUT_URL=${PORTAL_OIDC_LOGOUT_URL:-}
EOF
  tar -C "$work/bundle" -czf "$work/bundle.tgz" .
  awsr s3 cp "$work/bundle.tgz" "s3://${S3_BUCKET}/${key}" --only-show-errors
  rm -rf "$work"
  echo "$key"
}

cmd_deploy() {
  preflight
  : "${CUSTOMER_ID:?CUSTOMER_ID is required (lowercase, e.g. acme_corp)}"
  [[ "$CUSTOMER_ID" =~ ^[a-z][a-z0-9_]{1,62}$ ]] \
    || die "CUSTOMER_ID must match ^[a-z][a-z0-9_]{1,62}\$ (see common TenantIds)"
  : "${MAIL_HOSTNAME:?MAIL_HOSTNAME is required (FQDN your MX record points at)}"
  : "${RELAY_HOST:?RELAY_HOST is required (the customer upstream MTA)}"
  : "${RELAY_PORT:=25}"
  : "${LE_EMAIL:?LE_EMAIL is required (Lets Encrypt ACME contact email)}"
  # Idempotent: creates SSM secrets added after the first `up` (policy-reader-key, provisioner-key).
  secrets_up
  : "${IMAGE_REGISTRY:=ghcr.io/lehaneya}"
  : "${IMAGE_TAG:=latest}"
  : "${NAMESPACE:=smtp-prod}"
  : "${TLS_ENABLED:=true}"

  if [[ -n "${PORTAL_OIDC_ISSUER_URI:-}" && -z "${PORTAL_OIDC_CLIENT_ID:-}" ]]; then
    die "PORTAL_OIDC_ISSUER_URI is set but PORTAL_OIDC_CLIENT_ID is not"
  fi

  local iid; iid="$(instance_id)"
  [[ -n "$iid" ]] || die "no ${LEAN_NAME} instance — run '$0 up' first"

  if [[ -n "${PORTAL_HOSTNAME:-}" ]]; then
    # Instances created before the portal existed only have 25/587/80 open.
    local sg
    sg="$(awsr ec2 describe-instances --instance-ids "$iid" \
            --query 'Reservations[0].Instances[0].SecurityGroups[0].GroupId' --output text)"
    log "portal: ensuring ${sg} allows 443"
    awsr ec2 authorize-security-group-ingress --group-id "$sg" \
      --protocol tcp --port 443 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
  fi

  local key; key="$(bundle_and_upload)"
  log "uploaded s3://${S3_BUCKET}/${key}; running host deploy via SSM on ${iid}"

  local params
  params="$(jq -nc --arg b "$S3_BUCKET" --arg k "$key" --arg r "$AWS_REGION" '{commands: [
    "set -euo pipefail",
    "rm -rf /opt/smtp-proxy-lean/release && mkdir -p /opt/smtp-proxy-lean/release",
    "aws s3 cp --region \($r) s3://\($b)/\($k) /opt/smtp-proxy-lean/bundle.tgz --only-show-errors",
    "tar -C /opt/smtp-proxy-lean/release -xzf /opt/smtp-proxy-lean/bundle.tgz",
    "bash /opt/smtp-proxy-lean/release/host/deploy.sh"
  ], executionTimeout: ["1800"]}')"
  local cmd_id
  cmd_id="$(awsr ssm send-command --instance-ids "$iid" --document-name AWS-RunShellScript \
            --comment "${LEAN_NAME} deploy" --parameters "$params" \
            --query Command.CommandId --output text)"

  local status="Pending" waited=0
  while [[ "$status" =~ ^(Pending|InProgress|Delayed)$ ]]; do
    sleep 10; waited=$((waited + 10))
    status="$(awsr ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
              --query Status --output text 2>/dev/null || echo Pending)"
    (( waited % 60 == 0 )) && log "deploy ${status} (${waited}s)…"
    (( waited > 1900 )) && die "deploy still ${status} after ${waited}s (command ${cmd_id})"
  done
  awsr ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
    --query '[StandardOutputContent,StandardErrorContent]' --output text
  [[ "$status" == "Success" ]] || die "deploy finished with status ${status} (command ${cmd_id})"
  log "deploy succeeded"
}

cmd_stop() {
  preflight
  local iid; iid="$(instance_id)"
  [[ -n "$iid" ]] || die "no ${LEAN_NAME} instance"
  log "stopping ${iid} — EBS (~\$3.20/mo) and the Elastic IP (~\$3.65/mo) keep billing"
  awsr ec2 stop-instances --instance-ids "$iid" >/dev/null
  awsr ec2 wait instance-stopped --instance-ids "$iid"
  log "stopped"
}

cmd_start() {
  preflight
  local iid; iid="$(instance_id)"
  [[ -n "$iid" ]] || die "no ${LEAN_NAME} instance"
  awsr ec2 start-instances --instance-ids "$iid" >/dev/null
  awsr ec2 wait instance-running --instance-ids "$iid"
  local alloc; alloc="$(eip_allocation_id)"
  [[ -n "$alloc" ]] && awsr ec2 associate-address --allocation-id "$alloc" --instance-id "$iid" --allow-reassociation >/dev/null
  log "running at $(eip_public_ip). Pods take 2–4 minutes to become ready (ClamAV loads signatures)."
}

cmd_status() {
  preflight
  local iid; iid="$(instance_id)"
  printf '\nInstance:\n'
  if [[ -n "$iid" ]]; then
    awsr ec2 describe-instances --instance-ids "$iid" \
      --query 'Reservations[0].Instances[0].{Id:InstanceId,State:State.Name,Type:InstanceType,PublicIp:PublicIpAddress,Launched:LaunchTime}' \
      --output table
  else
    echo "  (none)"
  fi
  printf '\nElastic IP:   %s\n' "$(eip_public_ip || true)"
  printf 'S3 bucket:    '
  awsr s3api head-bucket --bucket "$S3_BUCKET" >/dev/null 2>&1 && echo "${S3_BUCKET}" || echo "(none)"
  printf 'Snapshots:    %s\n' "$(awsr ec2 describe-snapshots --owner-ids self \
    --filters "Name=tag:Name,Values=${LEAN_NAME}" --query 'length(Snapshots)' --output text 2>/dev/null || echo 0)"
  local spend
  spend="$(aws budgets describe-budget --account-id "$ACCOUNT_ID" --budget-name "${LEAN_NAME}-monthly" \
           --query 'Budget.CalculatedSpend.ActualSpend.Amount' --output text 2>/dev/null || true)"
  if [[ -n "$spend" ]]; then
    printf 'Budget:       $%s spent this month\n' "$spend"
  else
    printf 'Budget:       (none — set BUDGET_EMAIL and run up)\n'
  fi
  if [[ -n "$iid" ]]; then
    printf '\nFor pod status: %s shell, then: sudo k3s kubectl -n %s get pods\n' "$0" "${NAMESPACE:-smtp-prod}"
  fi
}

cmd_shell() {
  preflight
  require_bin session-manager-plugin
  local iid; iid="$(instance_id)"
  [[ -n "$iid" ]] || die "no ${LEAN_NAME} instance"
  awsr ssm start-session --target "$iid"
}

cmd_rdns() {
  preflight
  local fqdn="${1:-}"
  [[ -n "$fqdn" ]] || die "usage: $0 rdns <fqdn>   (the A record must already resolve to $(eip_public_ip))"
  local alloc; alloc="$(eip_allocation_id)"
  [[ -n "$alloc" ]] || die "no Elastic IP — run '$0 up' first"
  log "setting reverse DNS of $(eip_public_ip) to ${fqdn}"
  awsr ec2 modify-address-attribute --allocation-id "$alloc" --domain-name "$fqdn" >/dev/null
  log "done. Now submit the AWS port-25 removal request (see docs/guides/deployment.md, Shared prerequisites)."
}

cmd_down() {
  preflight
  local purge="" force=""
  for arg in "$@"; do
    case "$arg" in
      --purge) purge=1 ;;
      --force) force=1 ;;
      *) die "unknown flag: $arg" ;;
    esac
  done
  if [[ -z "$force" ]]; then
    warn "down terminates the instance (Postgres data on its root volume is lost unless you"
    warn "restore from a snapshot or the pg_dump in s3://${S3_BUCKET}/backups/), releases the"
    warn "Elastic IP, and deletes the security group, IAM role, DLM policy, SSM secrets and budget."
    warn "Re-run with --force to proceed. Add --purge to also delete the S3 bucket."
    exit 1
  fi

  local iid; iid="$(instance_id)"
  if [[ -n "$iid" ]]; then
    log "terminating ${iid}"
    awsr ec2 terminate-instances --instance-ids "$iid" >/dev/null
    awsr ec2 wait instance-terminated --instance-ids "$iid"
  fi
  local alloc; alloc="$(eip_allocation_id)"
  if [[ -n "$alloc" ]]; then
    log "releasing Elastic IP"
    awsr ec2 release-address --allocation-id "$alloc" || true
  fi
  local subnet vpc_id sg_id
  subnet="$(resolve_subnet)"; vpc_id="$(subnet_vpc "$subnet")"
  sg_id="$(security_group_id "$vpc_id")"
  if [[ -n "$sg_id" && "$sg_id" != "None" ]]; then
    log "deleting security group ${sg_id}"
    awsr ec2 delete-security-group --group-id "$sg_id" || true
  fi

  local role="${LEAN_NAME}-node"
  if aws iam get-instance-profile --instance-profile-name "$role" >/dev/null 2>&1; then
    log "deleting IAM instance profile + role ${role}"
    aws iam remove-role-from-instance-profile --instance-profile-name "$role" --role-name "$role" || true
    aws iam delete-instance-profile --instance-profile-name "$role" || true
  fi
  if aws iam get-role --role-name "$role" >/dev/null 2>&1; then
    aws iam delete-role-policy --role-name "$role" --policy-name "${LEAN_NAME}-node" || true
    aws iam detach-role-policy --role-name "$role" \
      --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore || true
    aws iam delete-role --role-name "$role" || true
  fi

  local policy_id
  policy_id="$(awsr dlm get-lifecycle-policies --target-tags "Backup=${LEAN_NAME}" \
               --query 'Policies[0].PolicyId' --output text 2>/dev/null || true)"
  if [[ -n "$policy_id" && "$policy_id" != "None" ]]; then
    log "deleting DLM policy ${policy_id}"
    awsr dlm delete-lifecycle-policy --policy-id "$policy_id" || true
  fi
  local snaps
  snaps="$(awsr ec2 describe-snapshots --owner-ids self --filters "Name=tag:Name,Values=${LEAN_NAME}" \
           --query 'Snapshots[].SnapshotId' --output text 2>/dev/null || true)"
  for s in $snaps; do
    log "deleting snapshot ${s}"
    awsr ec2 delete-snapshot --snapshot-id "$s" || true
  done

  for p in db-password management-api-key quarantine-api-key policy-reader-key provisioner-key ghcr-token \
           ai-anthropic-api-key ai-gemini-api-key ai-openai-api-key; do
    awsr ssm delete-parameter --name "${SSM_PREFIX}/${p}" >/dev/null 2>&1 || true
  done
  aws budgets delete-budget --account-id "$ACCOUNT_ID" --budget-name "${LEAN_NAME}-monthly" >/dev/null 2>&1 || true

  if [[ -n "$purge" ]]; then
    log "emptying and deleting s3://${S3_BUCKET} (all versions)"
    if awsr s3api head-bucket --bucket "$S3_BUCKET" >/dev/null 2>&1; then
      local batch
      while :; do
        batch="$(awsr s3api list-object-versions --bucket "$S3_BUCKET" --max-items 500 \
                 --query '{Objects: [Versions[], DeleteMarkers[]][] | [?Key != null].{Key:Key,VersionId:VersionId}}' \
                 --output json)"
        [[ "$(jq '.Objects | length' <<<"$batch")" -gt 0 ]] || break
        awsr s3api delete-objects --bucket "$S3_BUCKET" --delete "$batch" >/dev/null
      done
      awsr s3api delete-bucket --bucket "$S3_BUCKET" || true
    fi
  else
    log "kept s3://${S3_BUCKET} (quarantine + backups). Use --purge to delete it."
  fi
  log "down complete"
}

# Extra tenants provisioned through management-api (Phase 9b) listen on their own host ports.
cmd_port() {
  local action="$1" port="${2:-}" vpc_id sg_id
  [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( port >= 1 && port <= 65535 )) || die "usage: $0 ${action}-port <tcp port>"
  preflight
  vpc_id="$(subnet_vpc "$(resolve_subnet)")"
  sg_id="$(security_group_id "$vpc_id")"
  [[ -n "$sg_id" && "$sg_id" != "None" ]] || die "no ${LEAN_NAME} security group — run '$0 up' first"
  if [[ "$action" == open ]]; then
    awsr ec2 authorize-security-group-ingress --group-id "$sg_id" --protocol tcp --port "$port" \
      --cidr 0.0.0.0/0 >/dev/null 2>&1 && log "opened tcp/${port} on ${sg_id}" || log "tcp/${port} already open on ${sg_id}"
  else
    awsr ec2 revoke-security-group-ingress --group-id "$sg_id" --protocol tcp --port "$port" \
      --cidr 0.0.0.0/0 >/dev/null 2>&1 && log "closed tcp/${port} on ${sg_id}" || log "tcp/${port} was not open on ${sg_id}"
  fi
}

cmd="${1:-}"; shift || true
case "$cmd" in
  up)     cmd_up "$@" ;;
  deploy) cmd_deploy "$@" ;;
  stop)   cmd_stop "$@" ;;
  start)  cmd_start "$@" ;;
  status) cmd_status "$@" ;;
  shell)  cmd_shell "$@" ;;
  rdns)   cmd_rdns "$@" ;;
  open-port)  cmd_port open "$@" ;;
  close-port) cmd_port close "$@" ;;
  down)   cmd_down "$@" ;;
  *)
    cat <<EOF >&2
usage: $0 <command>

Settings are read from ${LEAN_ENV_FILE} if it exists (see lean.env.example).

Commands:
  up                 Create/refresh AWS resources: S3 bucket, SSM secrets, IAM role,
                     security group, EC2 instance (k3s via user-data), Elastic IP,
                     DLM snapshots, AWS Budget (set BUDGET_EMAIL).
  deploy             Apply the stack to the instance over SSM. Requires CUSTOMER_ID,
                     MAIL_HOSTNAME, RELAY_HOST, LE_EMAIL. Optional: POLICY_FILE,
                     IMAGE_REGISTRY, IMAGE_TAG, RELAY_PORT, TLS_ENABLED.
  stop | start       Stop/start the instance (demo mode: ~\$8/mo while stopped).
  status             Show instance, IP, bucket, snapshots and month-to-date spend.
  shell              SSM Session Manager shell (needs session-manager-plugin).
  rdns <fqdn>        Set reverse DNS on the Elastic IP.
  open-port <port>   Allow inbound TCP <port> (an API-provisioned tenant's SMTP or
  close-port <port>  submission port; the primary tenant uses 25/587).
  down --force       Delete everything except the S3 bucket. Add --purge for the bucket.
EOF
    exit 1
    ;;
esac
