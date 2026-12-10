# Deployment overview

This guide covers both production deployment paths for the SMTP Mail Security Proxy:

| | **Lean** (`deploy/aws-lean/`) | **EKS** (`deploy/aws/`) |
|---|---|---|
| Use it for | Pre-revenue, demos, first ~1–10 tenants | Paying customers who need HA and autoscaling |
| Compute | 1 × EC2 `t4g.large` running k3s | EKS + managed node group (≥5 × `t3.medium` in practice) |
| Database | Postgres 16 container + EBS snapshots + `pg_dump` to S3 | Shared RDS PostgreSQL (`db.t4g.small`+) |
| Ingress | Elastic IP → k3s ServiceLB on host :25/:587 | Shared NLB + per-tenant target groups |
| Secrets | SSM Parameter Store (SecureString) | Secrets Manager + Kubernetes Secrets |
| Availability | Single AZ, single node: minutes of downtime on reboot | Multi-node; RDS single-AZ by default |
| Monthly cost | **~$58** on-demand · **~$40** with 1-yr Savings Plan · **~$8** while stopped | **~$343 idle** (Starter tier) |

Full cost models are in [`costing.md`](../costing.md) (Tier 0 = lean; Starter/Growth/Scale = EKS).

**When to move from lean to EKS.** Move when any of these is true:

- memory on the node stays above about 60%, so the next step would be `t4g.xlarge` at +$49/mo
- a customer contract requires HA or multi-AZ
- you need more than one tenant on public port 25 (see [Lean limitations](deploy-lean.md#limitations))
- you reach roughly 10 or more tenants

Until then, EKS's fixed overhead costs about $280/mo more and buys nothing you need.

| Guide | Covers |
|---|---|
| [Lean deployment](deploy-lean.md) | `lean-up.sh`, day-to-day commands, `lean.env`, portal, backups, patching, limitations, troubleshooting |
| [EKS deployment](deploy-eks.md) | `bootstrap-aws.sh`, shared NLB, the Helm chart and its values, portal on S3 + CloudFront |
| [Management API reference](../reference/management-api.md) | API keys, portal logins (OIDC), audit log, automated provisioning |

## Shared prerequisites

Both paths need:

1. **AWS CLI v2** with credentials for the target account (`aws sts get-caller-identity` must work), plus `jq`, `envsubst` (gettext), `openssl`, `tar`.
2. **Container images on GHCR.** CI (`.github/workflows/ci.yml`) builds `linux/amd64` and `linux/arm64` images on every push to `main` and pushes them as:
   - `ghcr.io/<owner>/smtp-proxy:{latest,<git-sha>}`
   - `ghcr.io/<owner>/management-api:{latest,<git-sha>}`
   - `ghcr.io/<owner>/quarantine-service:{latest,<git-sha>}`

   GHCR packages are private by default. Either make them public (*Package settings → Change visibility*) or use a pull secret (see [Private images](deploy-lean.md#private-images)).
3. **A domain you control**, so you can create `A` and `MX` records. Example: `mail.example.com`.
4. **Port 25 egress unblocked.** AWS blocks outbound TCP/25 from EC2 (and EKS nodes) by default. Relaying clean mail and releasing quarantined mail both need it. To unblock it:
   1. Create an `A` record for your mail hostname that points at your public IP. That's the Elastic IP (lean) or the NAT Gateway EIP (EKS).
   2. Set reverse DNS on that IP. On lean, run `./deploy/aws-lean/lean-up.sh rdns mail.example.com`. On EKS, use `aws ec2 modify-address-attribute`.
   3. Submit the AWS [*Request to remove email sending limitations*](https://aws.amazon.com/forms/ec2-email-limit-rdns-request) form. Approval usually takes 1–2 business days.
5. **Inbound MX.** Point the customer domain's `MX` record at your mail hostname. Inbound :25 is not blocked by AWS.

## Verify a deployment end to end

Run this from a machine that can reach :25 on the target. Many home ISPs block outbound :25; if yours does, run it from the instance through `lean-up.sh shell`.

```bash
HOST=mail.example.com
RCPT=test@customer-domain.com

# Clean message → relayed to RELAY_HOST
swaks --server $HOST --to $RCPT --from probe@example.org --tls-optional

# EICAR test virus → 550 Malware detected
swaks --server $HOST --to $RCPT --from probe@example.org \
  --attach-type text/plain --attach-body 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'

# Credit-card number → 250 accepted and held in quarantine (object appears in S3)
swaks --server $HOST --to $RCPT --from probe@example.org --body 'card 4111 1111 1111 1111'
aws s3 ls s3://smtp-proxy-lean-<account>/ --recursive | tail
```

After 48 hours, confirm that the cost run-rate matches expectations:

```bash
aws ce get-cost-and-usage --granularity DAILY --metrics UnblendedCost \
  --time-period Start=$(date -u -d '3 days ago' +%F),End=$(date -u +%F) \
  --group-by Type=DIMENSION,Key=SERVICE
```

On lean you should see **no** EKS, NAT Gateway, Elastic Load Balancing or RDS line items, and the total should be under about $2/day.

## Migrating from lean to EKS

1. **Provision EKS** with `platform-up` and `shared-nlb-up` (see [EKS deployment](deploy-eks.md)). Deploy management-api and quarantine-service into `smtp-system`.
2. **Lower the DNS TTL.** Set the `A`/`MX` TTL to 300 seconds at least one day before cutover.
3. **Freeze and dump.** Run `./deploy/aws-lean/lean-up.sh shell`, then:
   ```bash
   sudo -i
   kubectl -n smtp-prod scale deploy --all --replicas=0
   kubectl -n smtp-prod exec postgres-0 -- pg_dump -U smtp_proxy -d management_api -Fc > /tmp/mgmt.dump
   kubectl -n smtp-prod exec postgres-0 -- pg_dump -U smtp_proxy -d quarantine -Fc > /tmp/quar.dump
   aws s3 cp /tmp/mgmt.dump s3://<bucket>/migration/
   aws s3 cp /tmp/quar.dump s3://<bucket>/migration/
   ```
   Lean uses two databases (`management_api`, `quarantine`), each holding `tenant_*` schemas. Restore them into the corresponding databases that management-api and quarantine-service use on RDS. Use `pg_restore --no-owner -d <db>` from a pod in the cluster.
4. **Reuse S3.** Point `QUARANTINE_S3_BUCKET` on EKS at the lean bucket so existing quarantine objects stay valid. Grant the EKS IRSA role access to that bucket, or `aws s3 sync` into the EKS bucket.
5. **Install the chart** per tenant using the EKS values (`ClusterIP` plus `targetGroupBinding`), instead of `values-lean.yaml`.
6. **Cut over.** Update the `A` record to the NLB, then follow the port-25 steps again for the new egress IP (the NAT Gateway EIP): reverse DNS, plus a new AWS request.
7. **Decommission lean** after a quiet week with `./deploy/aws-lean/lean-up.sh down --force`. Keep the bucket if EKS uses it.

## Teardown and cost guardrails

- **Keep the AWS Budget.** `lean-up.sh up` creates it when `BUDGET_EMAIL` is set. For EKS, create one by hand at about 1.2× the [`costing.md`](../costing.md) estimate.
- **Stop instead of delete** while you have no customers: `./lean-up.sh stop` costs about $8/mo.
- **After any teardown, check that nothing is left billing:**
  ```bash
  aws ec2 describe-instances --filters Name=tag:project,Values=smtp-mail-proxy \
    --query 'Reservations[].Instances[].[InstanceId,State.Name]' --output table
  aws ec2 describe-addresses --query 'Addresses[].[PublicIp,AssociationId,Tags[?Key==`Name`].Value|[0]]' --output table   # unattached EIPs still bill
  aws ec2 describe-nat-gateways --filter Name=state,Values=available --query 'NatGateways[].NatGatewayId'
  aws elbv2 describe-load-balancers --query 'LoadBalancers[].LoadBalancerName'
  aws eks list-clusters
  aws rds describe-db-instances --query 'DBInstances[].DBInstanceIdentifier'
  aws ec2 describe-snapshots --owner-ids self --filters Name=tag:Name,Values=smtp-proxy-lean --query 'length(Snapshots)'
  ```
- **CloudWatch Logs.** EKS control-plane log groups have no retention by default. Set one:
  ```bash
  aws logs put-retention-policy --log-group-name /aws/eks/<cluster>/cluster --retention-in-days 30
  ```
