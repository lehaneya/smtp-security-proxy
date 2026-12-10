# AWS Cost Estimate — SMTP Mail Proxy SaaS

**Generated**: 2026-05-03
**Region**: us-east-1
**Prepared by**: AWS Cost Analyst Agent
**Architecture source**: `deploy/aws/bootstrap-aws.sh`, `helm/smtp-proxy/values.yaml`, `helm/smtp-proxy/templates/targetgroupbinding.yaml`, `deploy/aws/clamav.yaml`, `deploy/aws/presidio.yaml`

---

## Executive Summary

| Tier | Customers | Emails/Day | Monthly Cost (Expected) | Annual Cost (Expected) |
|------|-----------|------------|------------------------|------------------------|
| **Lean (Tier 0)** — single EC2 + k3s | 0–~5 | ≤10,000 | **$58** (~$40 w/ Savings Plan; **~$8 stopped**) | $696 (~$480) |
| Starter | 5 | 10,000 | $343 | $4,116 |
| Growth | 25 | 100,000 | $842 | $10,104 |
| Scale | 100 | 500,000 | $2,570 | $30,840 |

> **Tier 0 (added 2026-12-03)** is the recommended pre-revenue deployment (`deploy/aws-lean/`); see the Tier 0 section below. Starter/Growth/Scale figures are for a **single shared EKS cluster** with **shared RDS** (schema-per-tenant) and **shared NLB** (port-based tenant routing). Both shared-infrastructure changes shipped 2026-05-03. See Changelog at the bottom for savings vs. prior baseline.
>
> **AWS specialist review note (2026-05-03)**: the shared NLB cost model is valid for controlled relay/submission traffic where customers can use assigned nonstandard ports. Standard internet MX delivery cannot specify a port; remote MTAs deliver to TCP/25. For true inbound MX service, use either one shared TCP/25 listener with application-level tenant routing, or return to per-tenant dedicated ingress. See Hidden Costs §2.

---

## Architecture Summary (from actual deploy scripts)

The bootstrap script (`deploy/aws/bootstrap-aws.sh`) provisions the following per-cluster:

- **EKS** — one cluster, managed node group `t3.medium`, desired=2 / min=2 / max=50, 50 GB EBS root volumes, private networking. The repo currently pins EKS `1.29`, which is past EKS support as of 2026-05-03; this estimate assumes upgrading to a currently standard-supported EKS version such as `1.35`.
- **NAT Gateway** — single instance (`vpc.nat.gateway: Single` in `cluster.yaml`)
- **ClamAV** — `deploy/aws/clamav.yaml`: 2 replicas, requests 500m CPU / 2 Gi RAM, limits 2 CPU / 4 Gi RAM
- **Presidio Analyzer** — `deploy/aws/presidio.yaml`: 2 replicas, requests 500m CPU / 1 Gi RAM, limits 2 CPU / 2 Gi RAM
- **RDS PostgreSQL 16** — one shared instance per cluster provisioned by `platform-up`; tenant isolation via Hibernate `MultiTenancyStrategy=SCHEMA` (`tenant_<customerId>` schemas, `public.customers` cross-tenant registry); master secret at `smtp-proxy/shared/db`
- **S3** — one shared quarantine bucket with per-tenant prefixes, versioning + SSE-AES256, no public access
- **Secrets Manager** — one shared DB credential secret. Per-tenant quarantine API keys are currently Kubernetes Secrets, not AWS Secrets Manager secrets.
- **CloudWatch** — cluster logging: audit + authenticator log types
- **NLB** — one cluster-level NLB (`smtp-proxy-shared`) provisioned by `shared-nlb-up`; per-tenant target groups created by `tenant-tg-up` with port-based routing (SMTP=2500+2N, submission=2500+2N+1); AWS Load Balancer Controller (IRSA-bound) renders `TargetGroupBinding` resources from `helm/smtp-proxy/templates/targetgroupbinding.yaml`; Helm `service.type` is now `ClusterIP`

---

## Pricing Assumptions (us-east-1, May 2026)

All prices are on-demand unless noted. Verify at https://calculator.aws/

| Item | Price Used | Source / Notes |
|------|------------|----------------|
| EKS cluster fee | $0.10/hr ($73/mo) | AWS EKS pricing |
| t3.medium EC2 | $0.0416/hr | On-demand Linux |
| EBS gp3 storage | $0.08/GB-month | Standard gp3 rate |
| RDS db.t4g.small (PostgreSQL) | $0.032/hr ($23.36/mo) | On-demand, single-AZ; covers ~5–15 tenants |
| RDS db.t4g.medium (PostgreSQL) | $0.065/hr ($47.45/mo) | On-demand, single-AZ; covers ~15–50 tenants |
| RDS db.r6g.large (PostgreSQL) | $0.208/hr ($151.84/mo) | On-demand, single-AZ; reserved for >500-schema planner pressure |
| RDS Proxy | $0.015/vCPU-hr × 2 vCPU × 730 hr ≈ $22.50/mo | Session-mode pooling; required at ~50+ tenants |
| RDS gp3 storage | $0.115/GB-month | RDS storage pricing |
| RDS backup storage | first 100% of DB size free | Standard retention policy |
| S3 Standard storage | $0.023/GB-month | First 50 TB tier |
| S3 PUT requests | $0.005 per 1,000 | Standard PUT/COPY/POST |
| S3 GET requests | $0.0004 per 1,000 | Standard GET/SELECT |
| NAT Gateway hourly | $0.045/hr ($32.40/mo) | Per NAT GW |
| NAT Gateway data processing | $0.045/GB | Per GB processed |
| NLB hourly | $0.0225/hr ($16.43/mo) | Network Load Balancer base fee |
| NLB data processing | $0.006/GB | Per GB processed through NLB |
| NLB NLCU | $0.006/NLCU-hr | TCP traffic; ~1 NLCU per few hundred concurrent connections |
| Public IPv4 address | $0.005/IP-hr ($3.65/IP-mo) | Applies to NAT Gateway EIP and public NLB IPv4 addresses; assumes 1 NAT EIP + 3 NLB subnet IPs |
| CloudWatch Logs ingestion | $0.50/GB ingested | Standard rate |
| CloudWatch Logs storage | $0.03/GB-month | After 5 GB free tier |
| Secrets Manager secret | $0.40/secret/month | Standard rate |
| Secrets Manager API calls | $0.05 per 10,000 calls | Rotation + app reads |
| Data transfer out to internet | $0.09/GB (first 10 TB) | Standard egress |
| Cross-AZ data transfer | $0.01/GB each direction | Inter-AZ within region |

---

## Tier 0 — Lean / Pre-revenue (0–~5 Customers)

> Added 2026-12-03. Source: `deploy/aws-lean/lean-up.sh`, `deploy/aws-lean/k8s/`, `deploy/aws-lean/values-lean.yaml`. Operating guide: `docs/deployment.md` §2.

**Why it exists.** With zero customers, the EKS Starter design costs about $343/mo, and almost all of it is fixed overhead rather than usage:

| Fixed item | $/mo |
|---|---|
| EKS control plane | 73 |
| 5 × t3.medium nodes | 152 |
| NAT Gateway | 33 |
| Shared NLB | 21 |
| 4 public IPv4 addresses | 15 |
| EBS root volumes | 20 |
| RDS | 26 |

Tier 0 removes every one of those fixed items.

**Architecture.** One Graviton EC2 instance runs k3s with the whole stack (smtp-proxy, management-api, quarantine-service, ClamAV, Presidio, Postgres), each at 1 replica:

- **Network:** public subnet with an Elastic IP; k3s ServiceLB binds host ports 25 and 587.
- **Secrets and backups:** secrets live in SSM Parameter Store. Backups are daily EBS snapshots plus a nightly `pg_dumpall` to S3.

| Resource | Unit Price | Qty | On-demand | 1-yr Compute SP | Stopped |
|---|---|---|---|---|---|
| EC2 t4g.large (2 vCPU / 8 GiB, Graviton) | $0.0672/hr | 730 hr | $49.06 | ~$31 | $0 |
| EBS gp3 root, encrypted | $0.08/GB-mo | 40 GB | $3.20 | $3.20 | $3.20 |
| Elastic IP (public IPv4) | $0.005/hr | 1 | $3.65 | $3.65 | $3.65 |
| EBS snapshots (DLM, 7 daily, incremental) | $0.05/GB-mo | ~15 GB | ~$0.75 | ~$0.75 | ~$0.75 |
| S3: quarantine + `pg_dump` backups + requests | $0.023/GB-mo | <20 GB | ~$0.50 | ~$0.50 | ~$0.25 |
| SSM Parameter Store (standard tier) | free | 3 params | $0 | $0 | $0 |
| CloudWatch (no Container Insights, no EKS logs) | — | — | ~$0.30 | ~$0.30 | $0 |
| Data transfer out (first 100 GB/mo free) | $0.09/GB | <100 GB | $0 | $0 | $0 |
| AWS Budget alert | free | 1 | $0 | $0 | $0 |
| **Total** | | | **~$58** | **~$40** | **~$8** |

**Not needed at Tier 0:** EKS control plane ($73), NAT Gateway ($33), NLB ($21), RDS ($26), extra public IPv4 ($11), Secrets Manager ($0.40), and four extra worker nodes with their EBS volumes (~$135).

**Memory sizing (8 GiB is the floor).** ClamAV was measured on 2026-12-03 with `clamav/clamav-debian:1.4` and `ConcurrentDatabaseReload no`:

- about 1.0 GB steady state
- about 1.02 GB immediately after a forced signature reload (no 2× spike)

Requests sum to about 3.7 GiB and limits to about 7 GiB; k3s, cert-manager and the OS take about 1.2 GiB. `t4g.medium` (4 GiB, ~$24.50/mo) does *not* fit unless Presidio is disabled.

**Capacity.** One node handles about 10,000 emails/day. The bottleneck is ClamAV CPU on large attachments, and the burstable t4g baseline is 40% per vCPU. Sustained CPU credit exhaustion is a signal to move to `m7g.large` (+$11/mo) or to EKS.

**Graduate to EKS (Starter) when:**

- a customer needs HA or multi-AZ
- node memory stays above 60%
- a second tenant needs public :25 (ServiceLB binds host :25 once)
- you reach roughly 10+ tenants

The next lean step up, `t4g.xlarge` (+$49/mo), is still about $230/mo cheaper than EKS Starter.

**Pre-revenue playbook.** Develop on the local kind stack (`deploy/kind/`, $0). Keep the lean instance **stopped** (about $8/mo) and start it only for demos and integration tests. Run it full-time only once the first customer's MX points at it. Buy a 1-yr Compute Savings Plan (no upfront) only after 2–3 months of steady full-time use.

---

## Tier 1 — Starter (5 Customers, ~10,000 Emails/Day)

### Node Sizing Analysis

Per-customer pod resource requests:
- `smtp-proxy`: 2 replicas × 250m CPU / 512 Mi RAM = **500m CPU / 1,024 Mi RAM** (from `helm/smtp-proxy/values.yaml`)
- `management-api`: 250m CPU / 256 Mi RAM (assumed)
- `quarantine-service`: 250m CPU / 256 Mi RAM (assumed)
- Per-customer total: **1,000m CPU / 1,536 Mi RAM**

> **Topology note**: the current Helm chart deploys only `smtp-proxy`; management-api and quarantine-service are referenced as shared services. This model intentionally keeps a conservative per-tenant allowance for those services because a production SaaS still needs that capacity somewhere. If management-api and quarantine-service are truly shared cluster services, the EC2 node count can be lower, especially at Growth and Scale.

Shared scanning (one set, 2 replicas each per `clamav.yaml` + `presidio.yaml`):
- ClamAV (2 replicas): 2 × 500m CPU / 2 Gi = **1,000m CPU / 4 Gi RAM**
- Presidio (2 replicas): 2 × 500m CPU / 1 Gi = **1,000m CPU / 2 Gi RAM**
- Shared scanning total: **2,000m CPU / 6 Gi RAM**

Cluster overhead (kube-system, cert-manager, CoreDNS): ~**500m CPU / 1 Gi RAM**

**Starter total requests**: (5 × 1,000m) + 2,000m + 500m = **7,500m CPU / 14.5 Gi RAM**

A `t3.medium` has 2 vCPU and 4 Gi RAM.  
Effective capacity per node (80% headroom): 1.6 vCPU / 3.2 Gi RAM.  
CPU-bound: 7,500m / 1,600m = **~5 nodes needed**. RAM-bound: 14.5 Gi / 3.2 Gi = **~5 nodes needed**. The cluster minimum of 2 is insufficient.

> **ASSUMPTION FLAG**: The default `desiredCapacity=2` is insufficient even at Starter tier due to ClamAV's 4 Gi RAM requirement plus two `smtp-proxy` replicas per tenant. The cluster auto-scaler will scale to at least 5 nodes. This estimate uses 5 nodes for Starter.

### Starter Cost Breakdown

#### 1. EKS Cluster Fee
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| EKS control plane | $0.10/hr | 1 cluster × 730 hr | **$73.00** |

#### 2. EC2 Worker Nodes (t3.medium, 5 nodes)
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| t3.medium on-demand | $0.0416/hr | 5 nodes × 730 hr | **$151.84** |

#### 3. EBS Volumes
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Node root volumes (gp3, 50 GB × 5) | $0.08/GB-mo | 250 GB | **$20.00** |
| PVC for ClamAV signatures (est. 5 GB gp3) | $0.08/GB-mo | 5 GB | **$0.40** |
| **EBS Total** | | | **$20.40** |

#### 4. RDS PostgreSQL (shared db.t4g.small, 5 tenants)
> Shipped 2026-05-03: one shared RDS instance with schema-per-tenant isolation. `platform-up` provisions a `db.t4g.small` (single-AZ, gp3, encrypted, 7-day backup, max-allocated-storage 100 GB). No RDS Proxy needed at this scale.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| db.t4g.small instance | $0.032/hr | 1 × 730 hr | **$23.36** |
| gp3 storage (20 GB shared) | $0.115/GB-mo | 20 GB | **$2.30** |
| **RDS Total** | | | **$25.66** |

#### 5. S3 Storage (Quarantine)
Calculation basis:
- 10,000 emails/day × 5% quarantine rate = 500 emails/day quarantined
- Average email size: 500 KB → 500 emails × 500 KB = 250 MB/day
- Monthly accumulation: 250 MB/day × 30 = 7.5 GB/month new storage
- Versioning overhead (est. 10% for version churn): +0.75 GB
- Steady-state storage at 90-day retention: ~22.5 GB (3 months × 7.5 GB)

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| S3 Standard storage (steady-state) | $0.023/GB-mo | 22.5 GB | **$0.52** |

#### 6. S3 Request Costs
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| PUT (quarantine ingest): 500/day × 30 = 15,000 | $0.005/1K | 15 K | **$0.08** |
| GET (release/review): est. 20% release rate = 3,000/mo | $0.0004/1K | 3 K | **$0.001** |
| LIST/HEAD operations (est. 5,000/mo) | $0.005/1K | 5 K | **$0.03** |
| **S3 Requests Total** | | | **$0.11** |

#### 7. NAT Gateway
Outbound traffic estimate (Starter):
- ClamAV freshclam signature updates: ~100 MB/day × 30 = 3 GB/month
- Container image pulls (amortized): ~1 GB/month
- Presidio model updates (amortized): ~0.5 GB/month
- App outbound (relay SMTP, health checks): ~2 GB/month
- Total NAT data: ~6.5 GB/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| NAT Gateway hourly | $0.045/hr | 1 × 730 hr | **$32.85** |
| NAT Gateway data processing | $0.045/GB | 6.5 GB | **$0.29** |
| **NAT Total** | | | **$33.14** |

#### 8. Network Load Balancer (SMTP Ingress)
> Shipped 2026-05-03: one shared NLB (`smtp-proxy-shared`) with per-tenant port-based target groups. Helm `service.type` is `ClusterIP`; `TargetGroupBinding` resources route SMTP/submission ports per tenant.

SMTP traffic: 10,000 emails/day. Average SMTP session ~50 KB. Total: 15 GB/month.
NLCU estimate: ~1 NLCU (low concurrent connection count at Starter).

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| NLB hourly | $0.0225/hr | 1 × 730 hr | **$16.43** |
| NLB data processing | $0.006/GB | 15 GB | **$0.09** |
| NLB NLCU | $0.006/NLCU-hr | 1 NLCU × 730 hr | **$4.38** |
| **NLB Total** | | | **$20.90** |

#### 9. CloudWatch Logs
Log volume estimates:
- EKS audit logs: ~50 MB/day → 1.5 GB/month
- Authenticator logs: ~10 MB/day → 0.3 GB/month
- Application logs (5 customers × 3 services): ~100 MB/day → 3 GB/month
- Total ingestion: ~4.8 GB/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Log ingestion | $0.50/GB | 4.8 GB | **$2.40** |
| Log storage (30-day retention, avg 2.4 GB stored) | $0.03/GB-mo | 2.4 GB | **$0.07** |
| **CloudWatch Total** | | | **$2.47** |

#### 10. Secrets Manager
Per bootstrap script: 1 shared DB secret in AWS Secrets Manager. Per-customer quarantine API keys are generated with `aws secretsmanager get-random-password`, but stored as Kubernetes Secrets, so they do not create per-customer Secrets Manager storage charges.
API calls: ~10,000 calls/month (password generation, pod startup reads, rotation checks).

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Secrets storage | $0.40/secret-mo | 1 secret | **$0.40** |
| API calls | $0.05/10K calls | 1 × 10K | **$0.05** |
| **Secrets Manager Total** | | | **$0.45** |

#### 11. Data Transfer
- Intra-cluster cross-AZ (scanning traffic between pods in different AZs): ~1 GB/month
- No significant internet egress at Starter (relay SMTP is internal/VPC-peered assumption)

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Cross-AZ data transfer (est.) | $0.01/GB × 2 | 1 GB | **$0.02** |
| **Data Transfer Total** | | | **$0.02** |

#### 12. Public IPv4 Addresses
Assumes eksctl creates public subnets across three AZs, the shared internet-facing NLB consumes one public IPv4 per enabled subnet, and the single NAT Gateway consumes one Elastic IP.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Public IPv4 addresses | $0.005/IP-hr | 4 IPs × 730 hr | **$14.60** |
| **Public IPv4 Total** | | | **$14.60** |

### Starter Monthly Total

| Service | Monthly Cost |
|---------|-------------|
| EKS Control Plane | $73.00 |
| EC2 Worker Nodes (5 × t3.medium) | $151.84 |
| EBS Volumes | $20.40 |
| RDS PostgreSQL (1 × db.t4g.small, shared) | $25.66 |
| S3 Storage | $0.52 |
| S3 Requests | $0.11 |
| NAT Gateway | $33.14 |
| NLB (SMTP ingress, shared) | $20.90 |
| CloudWatch Logs | $2.47 |
| Secrets Manager | $0.45 |
| Data Transfer | $0.02 |
| Public IPv4 Addresses | $14.60 |
| **TOTAL** | **$343.11** |

> **Starter Best Case** (Reserved 1yr EC2 + RDS ~40% savings on compute): **~$255/month**
> **Starter Expected**: **~$343/month**
> **Starter Worst Case** (autoscale beyond expected, peak scanning load, extra CW logs): **~$430/month**

**Per-customer cost at Starter**: $343 / 5 = **$68.60/customer/month**

---

## Tier 2 — Growth (25 Customers, ~100,000 Emails/Day)

### Node Sizing Analysis

Per-customer total: 1,000m CPU / 1,536 Mi RAM (same as Starter)
25 customers: 25 × 1,000m = 25,000m CPU / 37.5 Gi RAM
Shared scanning: 2,000m CPU / 6 Gi RAM
Cluster overhead: 500m CPU / 1 Gi RAM
**Total requests**: ~27,500m CPU / 44.5 Gi RAM

Effective t3.medium capacity (80%): 1.6 vCPU / 3.2 Gi RAM
- CPU-bound: 27,500m / 1,600m = 18 nodes
- RAM-bound: 44.5 Gi / 3.2 Gi = 14 nodes

**CPU dominates: ~18 nodes needed.** The current `cluster.yaml` has `maxSize: 50`, so Growth fits within the autoscaling ceiling. This estimate uses **18 nodes**.

> **ASSUMPTION FLAG**: if management-api and quarantine-service are deployed as shared services rather than per-tenant services, Growth node count drops materially. Keep the per-tenant allocation until production manifests make the shared-service topology explicit.

### Growth Cost Breakdown

#### 1. EKS Cluster Fee
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| EKS control plane | $0.10/hr | 1 × 730 hr | **$73.00** |

#### 2. EC2 Worker Nodes (t3.medium, 18 nodes)
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| t3.medium on-demand | $0.0416/hr | 18 × 730 hr | **$546.62** |

#### 3. EBS Volumes
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Node root volumes (50 GB × 18) | $0.08/GB-mo | 900 GB | **$72.00** |
| ClamAV PVC (5 GB) | $0.08/GB-mo | 5 GB | **$0.40** |
| **EBS Total** | | | **$72.40** |

#### 4. RDS PostgreSQL (shared db.t4g.medium, 25 tenants)
> Shipped 2026-05-03: shared RDS scales to `db.t4g.medium` at Growth tier (~15–50 customers). No RDS Proxy needed below 50 tenants.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| db.t4g.medium instance | $0.065/hr | 1 × 730 hr | **$47.45** |
| gp3 storage (75 GB shared) | $0.115/GB-mo | 75 GB | **$8.63** |
| **RDS Total** | | | **$56.08** |

#### 5. S3 Storage
- 100,000 emails/day × 5% quarantine = 5,000 emails/day → 2.5 GB/day new quarantine
- Monthly new storage: 2.5 GB × 30 = 75 GB/month
- Steady-state at 90-day retention: ~225 GB

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| S3 Standard storage | $0.023/GB-mo | 225 GB | **$5.18** |

#### 6. S3 Request Costs
- PUT: 5,000/day × 30 = 150,000 → 150 K requests
- GET (est. 20% release): 30,000 → 30 K requests
- LIST/HEAD: est. 50 K/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| PUT requests | $0.005/1K | 150 K | **$0.75** |
| GET requests | $0.0004/1K | 30 K | **$0.01** |
| LIST/HEAD requests | $0.005/1K | 50 K | **$0.25** |
| **S3 Requests Total** | | | **$1.01** |

#### 7. NAT Gateway
Outbound data at 10× Starter volume:
- ClamAV updates: 3 GB (same, updates are not per-customer)
- Container pulls (amortized): 1 GB
- App outbound (relay, APIs): 15 GB
- Total: ~19 GB/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| NAT Gateway hourly | $0.045/hr | 1 × 730 hr | **$32.85** |
| NAT data processing | $0.045/GB | 19 GB | **$0.86** |
| **NAT Total** | | | **$33.71** |

#### 8. Network Load Balancer (SMTP Ingress)
> Shipped 2026-05-03: shared NLB with per-tenant port-based target groups.

100,000 emails/day × avg 50 KB = 150 GB/month SMTP traffic.
NLCU estimate: ~3 NLCUs (moderate concurrent connection count at Growth).

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| NLB hourly | $0.0225/hr | 1 × 730 hr | **$16.43** |
| NLB data processing | $0.006/GB | 150 GB | **$0.90** |
| NLB NLCU | $0.006/NLCU-hr | 3 NLCU × 730 hr | **$13.14** |
| **NLB Total** | | | **$30.47** |

#### 9. CloudWatch Logs
- EKS audit + authenticator: ~1.8 GB/month (same cluster)
- Application logs (25 customers × 3 services, higher volume): ~15 GB/month
- Total: ~16.8 GB/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Log ingestion | $0.50/GB | 16.8 GB | **$8.40** |
| Log storage (30-day retention, avg 8.4 GB) | $0.03/GB-mo | 8.4 GB | **$0.25** |
| **CloudWatch Total** | | | **$8.65** |

#### 10. Secrets Manager
1 shared DB secret in AWS Secrets Manager. Per-customer quarantine API keys are Kubernetes Secrets.
API calls: ~50,000 calls/month.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Secrets storage | $0.40/secret-mo | 1 secret | **$0.40** |
| API calls | $0.05/10K | 5 × 10K | **$0.25** |
| **Secrets Manager Total** | | | **$0.65** |

#### 11. Data Transfer
Cross-AZ scanning traffic (25 customers, higher volume): ~5 GB/month.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Cross-AZ data transfer | $0.01/GB × 2 | 5 GB | **$0.10** |
| **Data Transfer Total** | | | **$0.10** |

#### 12. Public IPv4 Addresses
Assumes one NAT Gateway public IPv4 address and three public IPv4 addresses for the internet-facing shared NLB.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Public IPv4 addresses | $0.005/IP-hr | 4 IPs × 730 hr | **$14.60** |
| **Public IPv4 Total** | | | **$14.60** |

### Growth Monthly Total

| Service | Monthly Cost |
|---------|-------------|
| EKS Control Plane | $73.00 |
| EC2 Worker Nodes (18 × t3.medium) | $546.62 |
| EBS Volumes | $72.40 |
| RDS PostgreSQL (1 × db.t4g.medium, shared) | $56.08 |
| S3 Storage | $5.18 |
| S3 Requests | $1.01 |
| NAT Gateway | $33.71 |
| NLB (SMTP ingress, shared) | $30.47 |
| CloudWatch Logs | $8.65 |
| Secrets Manager | $0.65 |
| Data Transfer | $0.10 |
| Public IPv4 Addresses | $14.60 |
| **TOTAL** | **$842.47** |

> **Growth Best Case** (Reserved 1yr EC2 + RDS ~40% savings on compute): **~$600/month**
> **Growth Expected**: **~$842/month**
> **Growth Worst Case** (node autoscale peak, heavier scan load, log spikes): **~$1,180/month**

**Per-customer cost at Growth**: $842 / 25 = **$33.70/customer/month**

---

## Tier 3 — Scale (100 Customers, ~500,000 Emails/Day)

### Node Sizing Analysis

Per-customer total: 1,000m CPU / 1,536 Mi RAM
100 customers: 100 × 1,000m = 100,000m CPU / 150 Gi RAM
Shared scanning: 2,000m CPU / 6 Gi RAM
Cluster overhead: 500m CPU / 1 Gi RAM
**Total requests**: ~102,500m CPU / 157 Gi RAM

At t3.medium effective 1.6 vCPU / 3.2 Gi:
- CPU-bound: 102,500m / 1,600m = ~65 nodes
- RAM-bound: 157 Gi / 3.2 Gi = ~50 nodes

CPU dominates: **~65 nodes needed** under the conservative per-tenant service allocation. A `t3.large` improves memory headroom but does not improve CPU density:
- Effective capacity: 1.6 vCPU / 6.4 Gi
- CPU-bound: 102,500m / 1,600m = ~65 nodes
- RAM-bound: 157 Gi / 6.4 Gi = ~25 nodes
- Still CPU-bound at t3.large (~65 nodes needed)

> At Scale tier, use larger nodes such as `m6i.xlarge`/`m6a.xlarge` or split node groups by workload. This estimate uses **t3.medium × 65 nodes** only to preserve apples-to-apples comparison with lower tiers.

> **ASSUMPTION FLAG**: The current `maxSize: 50` is insufficient for this conservative per-tenant service model at 100 customers. It is sufficient only if management-api and quarantine-service are shared and the per-customer footprint is mostly the 2-replica smtp-proxy deployment. Either raise `maxSize` to ~70 or make the shared-service topology explicit and recalculate node count.

### Scale Cost Breakdown

#### 1. EKS Cluster Fee
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| EKS control plane | $0.10/hr | 1 × 730 hr | **$73.00** |

#### 2. EC2 Worker Nodes (t3.medium, 65 nodes)
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| t3.medium on-demand | $0.0416/hr | 65 × 730 hr | **$1,973.92** |

> Alternative: `m6i.xlarge` ($0.1920/hr) × ~27 nodes = **~$3,784/month** (higher unit cost but fewer nodes, better density, and more predictable scheduling). For cost efficiency, evaluate Graviton `m7g`/`c7g` node groups if images are multi-arch.

#### 3. EBS Volumes
| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Node root volumes (50 GB × 65) | $0.08/GB-mo | 3,250 GB | **$260.00** |
| ClamAV PVC (5 GB) | $0.08/GB-mo | 5 GB | **$0.40** |
| **EBS Total** | | | **$260.40** |

#### 4. RDS PostgreSQL (shared db.t4g.medium + RDS Proxy, 100 tenants)
> Shipped 2026-05-03: shared RDS stays on `db.t4g.medium` at Scale (well under the 500-schema planner threshold). RDS Proxy added at this tier (~50+ customers) for connection pooling in session mode.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| db.t4g.medium instance | $0.065/hr | 1 × 730 hr | **$47.45** |
| RDS Proxy (session mode, 2 vCPU) | $0.015/vCPU-hr | 2 vCPU × 730 hr | **$21.90** |
| gp3 storage (200 GB shared) | $0.115/GB-mo | 200 GB | **$23.00** |
| **RDS Total** | | | **$92.35** |

#### 5. S3 Storage
- 500,000 emails/day × 5% quarantine = 25,000 emails/day quarantined
- 25,000 × 500 KB = 12.5 GB/day new quarantine
- Monthly new: 375 GB/month
- Steady-state at 90-day retention: ~1,125 GB (1.1 TB)

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| S3 Standard storage | $0.023/GB-mo | 1,125 GB | **$25.88** |

#### 6. S3 Request Costs
- PUT: 25,000/day × 30 = 750,000 → 750 K requests
- GET: 150,000 → 150 K
- LIST/HEAD: est. 200 K/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| PUT requests | $0.005/1K | 750 K | **$3.75** |
| GET requests | $0.0004/1K | 150 K | **$0.06** |
| LIST/HEAD requests | $0.005/1K | 200 K | **$1.00** |
| **S3 Requests Total** | | | **$4.81** |

#### 7. NAT Gateway
- ClamAV updates: 3 GB (unchanged)
- Container pulls + image refreshes (amortized): 2 GB
- App outbound (relay, health, API calls): 60 GB
- Total: ~65 GB/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| NAT Gateway hourly | $0.045/hr | 1 × 730 hr | **$32.85** |
| NAT data processing | $0.045/GB | 65 GB | **$2.93** |
| **NAT Total** | | | **$35.78** |

#### 8. Network Load Balancer (SMTP Ingress)
> Shipped 2026-05-03: shared NLB with per-tenant port-based target groups.

500,000 emails/day × avg 50 KB = 750 GB/month SMTP traffic.
NLCU estimate: ~8 NLCUs (high concurrent connection count at Scale; new connections ~6/sec × sustained peak ≈ 8 NLCUs).

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| NLB hourly | $0.0225/hr | 1 × 730 hr | **$16.43** |
| NLB data processing | $0.006/GB | 750 GB | **$4.50** |
| NLB NLCU | $0.006/NLCU-hr | 8 NLCU × 730 hr | **$35.04** |
| **NLB Total** | | | **$55.97** |

#### 9. CloudWatch Logs
- EKS audit + authenticator: ~1.8 GB/month
- Application logs (100 customers × 3 services, high volume): ~60 GB/month
- Total: ~61.8 GB/month

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Log ingestion | $0.50/GB | 61.8 GB | **$30.90** |
| Log storage (30-day retention, avg 30.9 GB) | $0.03/GB-mo | 30.9 GB | **$0.93** |
| **CloudWatch Total** | | | **$31.83** |

#### 10. Secrets Manager
1 shared DB secret in AWS Secrets Manager. Per-customer quarantine API keys are Kubernetes Secrets.
API calls: ~200,000 calls/month.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Secrets storage | $0.40/secret-mo | 1 secret | **$0.40** |
| API calls | $0.05/10K | 20 × 10K | **$1.00** |
| **Secrets Manager Total** | | | **$1.40** |

#### 11. Data Transfer
Cross-AZ scanning traffic (heavy load): ~20 GB/month.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Cross-AZ data transfer | $0.01/GB × 2 | 20 GB | **$0.40** |
| **Data Transfer Total** | | | **$0.40** |

#### 12. Public IPv4 Addresses
Assumes one NAT Gateway public IPv4 address and three public IPv4 addresses for the internet-facing shared NLB.

| Resource | Unit Price | Qty | Monthly |
|----------|-----------|-----|---------|
| Public IPv4 addresses | $0.005/IP-hr | 4 IPs × 730 hr | **$14.60** |
| **Public IPv4 Total** | | | **$14.60** |

### Scale Monthly Total

| Service | Monthly Cost |
|---------|-------------|
| EKS Control Plane | $73.00 |
| EC2 Worker Nodes (65 × t3.medium) | $1,973.92 |
| EBS Volumes | $260.40 |
| RDS PostgreSQL (1 × db.t4g.medium + Proxy, shared) | $92.35 |
| S3 Storage | $25.88 |
| S3 Requests | $4.81 |
| NAT Gateway | $35.78 |
| NLB (SMTP ingress, shared) | $55.97 |
| CloudWatch Logs | $31.83 |
| Secrets Manager | $1.40 |
| Data Transfer | $0.40 |
| Public IPv4 Addresses | $14.60 |
| **TOTAL** | **$2,570.34** |

> **Scale Best Case** (Compute Savings Plan 1yr ~40% off EC2, RDS Reserved ~40% off): **~$1,680/month**
> **Scale Expected**: **~$2,570/month**
> **Scale Worst Case** (autoscale above model, extra egress, RDS IOPS burst): **~$3,600/month**

**Per-customer cost at Scale**: $2,570 / 100 = **$25.70/customer/month**

---

## Summary Across All Tiers

| Scenario | Starter (5 customers) | Growth (25 customers) | Scale (100 customers) |
|----------|----------------------|----------------------|----------------------|
| Best Case | $255/mo ($3,060/yr) | $600/mo ($7,200/yr) | $1,680/mo ($20,160/yr) |
| Expected | $343/mo ($4,116/yr) | $842/mo ($10,104/yr) | $2,570/mo ($30,840/yr) |
| Worst Case | $430/mo ($5,160/yr) | $1,180/mo ($14,160/yr) | $3,600/mo ($43,200/yr) |
| Per-customer (expected) | $68.60 | $33.70 | $25.70 |

### Cost Composition at Each Tier (Expected)

| Service | Starter | % | Growth | % | Scale | % |
|---------|---------|---|--------|---|-------|---|
| EKS Control Plane | $73 | 21% | $73 | 9% | $73 | 3% |
| EC2 Worker Nodes | $152 | 44% | $547 | 65% | $1,974 | 77% |
| EBS Volumes | $20 | 6% | $72 | 9% | $260 | 10% |
| RDS PostgreSQL (shared) | $26 | 7% | $56 | 7% | $92 | 4% |
| NAT Gateway | $33 | 10% | $34 | 4% | $36 | 1% |
| NLB (shared) | $21 | 6% | $30 | 4% | $56 | 2% |
| CloudWatch | $2 | 1% | $9 | 1% | $32 | 2% |
| Secrets Manager | $0 | 0% | $1 | 0% | $1 | 0% |
| S3 + Requests | $1 | 0% | $6 | 1% | $31 | 2% |
| Public IPv4 | $15 | 4% | $15 | 2% | $15 | 1% |

---

## Hidden Costs and Architecture Tradeoffs

### 1. RDS — Shared Schema-per-Tenant (Shipped 2026-05-03)

The platform now uses a single shared RDS instance per cluster provisioned by `platform-up`. Tenant isolation is enforced via Hibernate `MultiTenancyStrategy=SCHEMA`: each customer owns a `tenant_<customerId>` Postgres schema; the `public` schema holds the cross-tenant `customers` registry.

**Baseline (per-customer db.t4g.micro)**: $69.90/mo at Starter, $349.50/mo at Growth, $1,398.00/mo at Scale.
**Shipped (shared instance)**:
- Starter: `db.t4g.small` → **$25.66/mo** (saving **$44.24/mo**)
- Growth: `db.t4g.medium` → **$56.08/mo** (saving **$293.42/mo**)
- Scale: `db.t4g.medium` + RDS Proxy → **$92.35/mo** (saving **$1,305.65/mo, ~$15,668/year**)

Scaling guidance: `db.t4g.small` covers ~5–15 customers; bump to `db.t4g.medium` at ~15–50; add RDS Proxy at ~50+ (session-mode pooling required by Hibernate schema multi-tenancy); consider `db.r6g.large` only if query planner performance degrades beyond 500 schemas.

### 2. NLB — Shared Cluster-Level NLB (Shipped 2026-05-03)

The Helm chart now defaults `service.type: ClusterIP`. The `shared-nlb-up` bootstrap command provisions one cluster-level NLB (`smtp-proxy-shared`) and installs the AWS Load Balancer Controller (IRSA-bound, kube-system). Per-tenant target groups are created by `tenant-tg-up` with port-based routing; `TargetGroupBinding` resources are rendered by `helm/smtp-proxy/templates/targetgroupbinding.yaml`.

**Critical SMTP caveat**: MX records do not include TCP ports. Public internet MTAs will connect to port 25 on the host returned by MX lookup. Therefore, per-tenant port-based routing (`2500+2N`) is not a valid design for standard inbound MX delivery unless every sender is a controlled upstream relay that can be configured to use a nonstandard port. For normal SMB inbound email, use one shared NLB listener on TCP/25 and route tenants inside `smtp-proxy` by recipient domain/customer policy, or use per-tenant ingress resources.

Cost impact:
- **Controlled relay/submission traffic**: the shared NLB cost model in this document is valid.
- **Standard inbound MX with app-level tenant routing**: one shared NLB is still valid and may be slightly cheaper than this model because it needs fewer listeners/target groups.
- **Standard inbound MX with hard network isolation per tenant**: use per-tenant NLBs or per-tenant public IPs; add back roughly `$4.38/customer/month` plus public IPv4 charges where dedicated addresses are allocated.

**Baseline (per-customer NLB, old `service.type: LoadBalancer` default)**:
- Per NLB minimum: ~$4.38/mo base fee
- At 5 customers: ~$21.90/mo; at 25: ~$109.50/mo; at 100: **~$438/mo** just in NLB base fees, before data processing

**Shipped (shared NLB)**:
- Starter: **$20.90/mo** (saving **$1.00/mo** — Starter was already near single-NLB cost)
- Growth: **$30.47/mo** (saving **~$79/mo** vs. 25 × per-customer NLBs)
- Scale: **$55.97/mo** (saving **~$382/mo** vs. 100 × per-customer NLBs, **~$4,584/year**)

### 3. ClamAV Signature Update Bandwidth

ClamAV `freshclam` runs on a schedule (default: 12 checks/day, update when database changes). The `main.cvd` + `daily.cvd` + `bytecode.cvd` databases total approximately 250–400 MB.

Daily update bandwidth estimate:
- Incremental updates (`.cdiff` files): typically 1–5 MB/update
- Full database refresh (once weekly): ~350 MB
- Monthly total: (30 days × 5 MB incremental) + (4 × 350 MB full) = **~1,550 MB = 1.55 GB/month**

This traffic routes through the NAT Gateway at $0.045/GB = **~$0.07/month** — negligible cost but worth noting as it cannot be eliminated (ClamAV must reach `database.clamav.net` externally).

**Optimization**: Deploy a ClamAV mirror or use `clamav-unofficial-sigs` within the VPC. One freshclam instance mirrors externally; all ClamAV pods pull internally. This eliminates NAT charges for signature updates and reduces update latency.

### 4. S3 Egress on Message Release

When a quarantined email is released to the recipient, the quarantine-service retrieves it from S3 and relays it via SMTP. At the assumed 20% release rate:

- Starter: 500 quarantined/day × 20% × 500 KB × 30 = 1.5 GB/month released
- Growth: 5,000/day × 20% × 500 KB × 30 = 15 GB/month released
- Scale: 25,000/day × 20% × 500 KB × 30 = 75 GB/month released

If the quarantine-service streams directly from S3 to the relay host via the internet (not within VPC), S3 data transfer out to internet applies at $0.09/GB:
- Scale egress cost: 75 GB × $0.09 = **$6.75/month additional**

If the relay host is within the same region VPC, this egress is free. **Verify relay host placement** — if it is an on-premise MTA or a third-party service, S3 egress charges apply.

### 5. EKS Version and maxSize Constraints

The repo currently pins EKS `1.29`, which is past the EKS support lifecycle as of 2026-05-03. The cost model assumes the cluster is upgraded to a standard-supported version such as `1.35` and therefore uses the standard `$0.10/hr` EKS control-plane fee. If the cluster is ever left on an extended-support Kubernetes version, add `$0.50/hr` or about **$365/month** per cluster.

The `cluster.yaml` now hardcodes `maxSize: 50`. That is enough for Growth in this model, but not enough for Scale if management-api and quarantine-service capacity is allocated per tenant. In the conservative Scale model above, roughly 65 `t3.medium` nodes are required. If those services are shared, `maxSize: 50` is likely sufficient.

**Action required**: either raise `maxSize` to ~70 for the conservative per-tenant service model, or document/deploy management-api and quarantine-service as shared services and recalculate Scale node count.

### 6. RDS Storage Autoscaling

The bootstrap script sets `--max-allocated-storage 100` on the shared RDS instance, which enables autoscaling up to 100 GB. Monitor storage growth as tenant count increases; at Scale this document estimates 200 GB of RDS storage, so the 100 GB ceiling must be raised to at least 300 GB during provisioning.

### 7. Secrets Manager Cost at Scale

The current bootstrap script stores only the shared RDS master credential in AWS Secrets Manager. Per-customer quarantine API keys are Kubernetes Secrets, so Secrets Manager is not a material cost driver unless the design changes to store those keys in Secrets Manager. If that change is made, add `$0.40/customer/month` plus API calls.

---

## Cost Optimization Recommendations

### High Impact

1. **Purchase 1-Year Compute Savings Plan for EC2 nodes**
   - EC2 nodes are the #1 cost driver at all tiers. A 1-year Compute Savings Plan provides ~37% discount on on-demand.
   - At Scale: saves roughly **$730/month** (~$8,760/year) on EC2 alone if the conservative 65-node model holds
   - EC2 Reserved Instances (1yr, no upfront) provide similar savings with less flexibility

2. **Purchase 1-Year RDS Reserved Instance**
   - 1-year reserved `db.t4g.medium` saves ~40% on the instance fee
   - At Scale: $47.45 × 40% = **~$19/month savings** ($228/year) — modest in isolation but pairs with EC2 Savings Plan for a combined commitment discount strategy

### Medium Impact

3. **Right-size worker nodes at Growth/Scale**
   - The conservative model is CPU-bound, so `t3.large` does not reduce node count because it still has 2 vCPU. It only helps if memory pressure is the real bottleneck.
   - For Scale, benchmark `c7g.xlarge`, `m7g.xlarge`, `m6a.xlarge`, or split node groups by workload. Larger nodes reduce Kubernetes scheduling overhead and EBS root volume count, but may increase raw compute cost.
   - If management-api and quarantine-service are shared services, recalculate node count before buying commitments; the Scale footprint may be closer to ~34 `t3.medium` nodes instead of 65.

4. **Enable S3 Intelligent-Tiering for quarantine storage**
   - Quarantine emails older than 30 days are rarely accessed until release
   - S3 Intelligent-Tiering moves infrequent-access objects to IA tier ($0.0125/GB) after 30 days
   - At Scale with 1,125 GB steady-state, ~75% in IA tier: saves ~$7.50/month — modest but free to enable

5. **CloudWatch Log retention policy**
   - Set log group retention to 30 days (application logs) and 90 days (audit logs) — without a retention policy, CloudWatch stores logs indefinitely and charges for storage
   - At Scale: prevents unbounded storage cost accumulation

6. **Keep per-tenant secrets out of Secrets Manager unless rotation/audit requires it**
   - The current design already avoids per-customer Secrets Manager storage by using Kubernetes Secrets for quarantine API keys.
   - If compliance requires Secrets Manager for tenant keys, budget `$0.40/customer/month` plus API calls and CloudTrail/S3 log retention if audited.

### Low Impact / Architectural

7. **Internal ClamAV mirror for signature updates**
   - Eliminates NAT bandwidth for freshclam; reduces update time
   - Cost: negligible (runs in-cluster); saves ~$0.07/month NAT cost (benefit is reliability, not cost)

8. **VPC Endpoints for S3 and Secrets Manager**
   - Add S3 gateway endpoint (free) and Secrets Manager interface endpoint ($0.01/hr = $7.30/month)
   - S3 gateway endpoint eliminates all S3 traffic from NAT Gateway data processing charges
   - At Scale with 75 GB S3 release traffic through NAT: saves ~$3.38/month; pays for itself if releasing many emails

---

## Per-Customer SaaS Pricing Guidance

Based on the infrastructure cost model, suggested minimum SaaS pricing to achieve 70% gross margin:

| Tier | AWS Cost/Customer | At 70% Margin | Suggested List Price |
|------|------------------|---------------|---------------------|
| Starter (1–5 customers) | $68.60 | $229 | $249/month |
| Growth (6–25 customers) | $33.70 | $112 | $149/month |
| Scale (26–100 customers) | $25.70 | $86 | $99/month |

Note: These are AWS infrastructure costs only. Add staffing, support, software licensing, and overhead for fully-loaded COGS.

---

## Notes

- All prices are AWS public on-demand pricing for us-east-1 as of May 2026. Prices change periodically — verify at https://calculator.aws/
- Estimates assume Linux instances throughout (no Windows licensing surcharge)
- Free tier benefits are NOT applied (assumed production account beyond free tier period)
- EKS `1.29` is NOT a valid long-term production assumption on 2026-05-03. Upgrade the cluster config to a standard-supported EKS version before using this estimate for launch planning.
- Multi-AZ RDS is NOT included (the bootstrap script provisions a single-AZ shared instance); adding Multi-AZ would roughly double RDS instance costs ($23–$95/mo additional depending on tier)
- EKS Fargate profiles are not used (managed node groups only, per `cluster.yaml`)
- Data transfer pricing: first 100 GB/month to internet is free from EC2; subsequent is $0.09/GB. Estimated transfers above do not exceed the free tier for Starter
- Route 53 and ACM (for cert-manager alternative) are not included; cert-manager with Let's Encrypt has no certificate cost, only compute cost (already included in EKS nodes)
- Public IPv4 charges are included for one NAT Gateway EIP and three public NLB addresses. If AWS creates a different number of NLB addresses because of subnet/AZ selection, adjust by `$3.65/IP/month`.
- AWS Support plan costs are not included; Business Support (10% of monthly bill) would add roughly $34–257/month depending on tier, before any minimum support fee rules.

---

## Changelog

### 2026-12-03 — Lean single-node deployment (Tier 0)

**Change**: Added `deploy/aws-lean/`, which runs the full stack on one `t4g.large` instance with k3s. The changes this required:

- Postgres runs in a container instead of on RDS.
- The Elastic IP and ServiceLB replace the NLB, and the public subnet removes the need for a NAT Gateway.
- Secrets move from Secrets Manager to SSM Parameter Store.
- Backups use DLM snapshots plus `pg_dump` to S3.
- An AWS Budget alarm is created.
- CI now publishes multi-arch (amd64 + arm64) images to GHCR.
- EKS `cluster.yaml` is bumped from 1.29 to 1.35, which avoids the extended-support fee (+$365/mo).
- Presidio images are pinned.

**Savings vs. EKS Starter at zero customers**: $343 → $58/mo running (**-$285/mo, -$3,420/yr**), or $8/mo stopped (**-$335/mo**).


### 2026-05-03 — Shared RDS (Phase 6)

**Change**: Replaced per-customer `db.t4g.micro` instances with a single shared RDS PostgreSQL instance per cluster. Tenant isolation is via Hibernate `MultiTenancyStrategy=SCHEMA`. Instance is provisioned by `deploy/aws/bootstrap-aws.sh platform-up`.

**Savings vs. 2026-05-02 baseline**:
- Starter: $69.90 → $25.66/mo (**-$44.24/mo**)
- Growth: $349.50 → $56.08/mo (**-$293.42/mo, -$3,521/yr**)
- Scale: $1,398.00 → $92.35/mo (**-$1,305.65/mo, -$15,668/yr**)

### 2026-05-03 — Shared NLB (Phase 7)

**Change**: Replaced per-tenant `LoadBalancer` services (one NLB per customer namespace) with a single cluster-level NLB (`smtp-proxy-shared`). Helm `service.type` changed to `ClusterIP`; per-tenant routing via `TargetGroupBinding` resources (port-based: SMTP=2500+2N, submission=2500+2N+1). Bootstrap commands: `shared-nlb-up` / `shared-nlb-down` / `tenant-tg-up` / `tenant-tg-down`.

**Savings vs. 2026-05-02 baseline** (ALB shared estimate replaced with NLB shared; comparison is vs. the per-tenant NLB model that was the actual default):
- Starter: per-customer NLBs ~$21.90 → $20.90/mo (**-$1.00/mo** — already near single-unit cost)
- Growth: per-customer NLBs ~$109.50 → $30.47/mo (**-$79.03/mo, -$948/yr**)
- Scale: per-customer NLBs ~$438.00 → $55.97/mo (**-$382.03/mo, -$4,584/yr**)
