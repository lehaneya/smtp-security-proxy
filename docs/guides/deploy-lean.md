# Lean deployment (k3s on one EC2 instance)

The recommended path until revenue justifies EKS. Read [Deployment overview](deployment.md) first for the comparison and the [shared prerequisites](deployment.md#shared-prerequisites).

## Architecture

```
Internet :25/:587 ──► Elastic IP ──► EC2 t4g.large  (default VPC public subnet; no NAT)
          :80 (ACME) ─┤               Amazon Linux 2023 + k3s
         :443 (portal)┘               ├─ traefik            (Let's Encrypt HTTP-01; portal + /api when PORTAL_HOSTNAME is set)
                                      ├─ ServiceLB          (binds host :25/:587 → smtp-proxy)
                                      └─ namespace smtp-prod
                                          ├─ smtp-proxy-<tenant>   Helm chart, 1 replica
                                          ├─ management-api        1 replica
                                          ├─ quarantine-service    1 replica ──► S3 (instance profile)
                                          ├─ clamav                1 replica, signatures on PVC
                                          ├─ presidio-analyzer     1 replica
                                          ├─ postgres              StatefulSet, local-path PVC
                                          └─ postgres-backup       CronJob: pg_dumpall ──► S3
Admin access: SSM Session Manager only (no SSH port open)
```

## What `lean-up.sh up` creates

| Resource | Name / details | Cost |
|---|---|---|
| S3 bucket | `smtp-proxy-lean-<account>`. Holds quarantine objects plus the `backups/` and `deploy/` prefixes. Versioned, SSE-S3, public access blocked. Lifecycle rules expire noncurrent versions after 7 days, backups after 30 days and deploy bundles after 14 days. | < $1 |
| SSM parameters | `/smtp-proxy/lean/{db-password,management-api-key,quarantine-api-key,policy-reader-key,provisioner-key}`. SecureString, standard tier, generated once. Optional, put by you: `ai-anthropic-api-key`, `ai-gemini-api-key`, `ai-openai-api-key` for the [ai-gateway](../reference/ai-gateway.md#deployment) (synced to Secret `ai-gateway-secrets`). | free |
| IAM role + instance profile | `smtp-proxy-lean-node`. `AmazonSSMManagedInstanceCore`, plus an inline policy (`node-policy.json`) limited to this bucket and this SSM prefix. | free |
| Security group | `smtp-proxy-lean`. Inbound only on TCP 25, 587 and 80. | free |
| EC2 instance | `t4g.large`, AL2023 arm64. IMDSv2 required with hop limit 2, so pods can use the instance role. 40 GB encrypted gp3 root volume. First boot runs `user-data.sh`. | $49.06 + $3.20 |
| Elastic IP | Tagged `smtp-proxy-lean`. Stable public IP for the MX target and reverse DNS. | $3.65 |
| DLM policy | Daily snapshot of the root volume at 06:00 UTC, keeping 7. | ~$1 |
| AWS Budget | `smtp-proxy-lean-monthly`. Emails `BUDGET_EMAIL` when actual spend exceeds $60, or forecast spend exceeds $40. | free |

Everything is tagged `project=smtp-mail-proxy`, so you can filter by that tag in Cost Explorer.

## Step by step

```bash
cd deploy/aws-lean
cp lean.env.example lean.env      # gitignored; edit it
$EDITOR lean.env                  # at minimum: BUDGET_EMAIL, CUSTOMER_ID, MAIL_HOSTNAME, RELAY_HOST, LE_EMAIL

./lean-up.sh up                   # ~3 min, plus ~3–5 min for k3s first boot
```

1. **DNS.** Create `A mail.example.com → <Elastic IP printed by up>`, then:
   ```bash
   ./lean-up.sh rdns mail.example.com
   ```
   Then submit the port-25 request described in [Shared prerequisites](deployment.md#shared-prerequisites).
2. **Deploy.** If DNS doesn't resolve yet, set `TLS_ENABLED=false` in `lean.env` for the first deploy. Otherwise the Let's Encrypt challenge cannot complete and the smtp-proxy pod waits on its certificate Secret.
   ```bash
   ./lean-up.sh deploy
   ```
   `deploy` tars `k8s/`, `host/`, the Helm chart and `values-lean.yaml`, and uploads the bundle to `s3://<bucket>/deploy/`. It then runs `host/deploy.sh` on the instance through SSM `send-command`. That script:
   1. waits for k3s
   2. copies the SSM secrets into the `lean-secrets` Secret
   3. installs cert-manager v1.16.2 (always: it also runs the internal CA) and, with `TLS_ENABLED=true`, the `letsencrypt-lean` ClusterIssuer
   4. applies the internal CA (`k8s/05-internal-ca.yaml`), waits for its certificates and publishes the CA's public certificate as `internal-ca-bundle` (ConfigMap and Secret); see [Internal TLS](../security.md#internal-tls)
   5. applies the rest of `k8s/*.yaml` and waits for each workload
   6. creates the tenant schemas (`POST /admin/v1/tenants/<CUSTOMER_ID>` on management-api)
   7. runs `helm upgrade --install smtp-proxy-<customer>` with `values-lean.yaml`

   The first deploy takes 5–10 minutes, mostly ClamAV downloading its signature database.
3. **MX.** Once a test message passes (see [Verify](deployment.md#verify-a-deployment-end-to-end)), point the customer's `MX` record at `mail.example.com`.

Re-run `./lean-up.sh deploy` after every image or config change. It's idempotent. Pin `IMAGE_TAG` to a git SHA for repeatable deploys.

## Day-to-day commands

| Command | What it does |
|---|---|
| `./lean-up.sh status` | Shows instance state, public IP, bucket, snapshot count and month-to-date spend |
| `./lean-up.sh shell` | Opens an SSM shell (needs the [session-manager-plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html)). Then run `sudo -i` and `kubectl -n smtp-prod get pods` |
| `./lean-up.sh stop` | **Demo mode.** Stops the instance. Compute billing stops, but EBS and the EIP continue (~$8/mo). Sending MTAs queue mail and retry for days. |
| `./lean-up.sh start` | Starts the instance and re-associates the EIP. Pods are ready in 2–4 minutes. |
| `./lean-up.sh down --force` | Terminates the instance and deletes the EIP, SG, IAM role, DLM policy, snapshots, SSM secrets and budget. **The S3 bucket is kept.** |
| `./lean-up.sh down --force --purge` | Does the same, and also empties and deletes the bucket, including all object versions. |

To reach management-api (it has no public port), open `./lean-up.sh shell` and run:

```bash
sudo -i
kubectl -n smtp-prod port-forward svc/management-api 8080:8080 &
curl -H "X-API-Key: $(kubectl -n smtp-prod get secret lean-secrets -o jsonpath='{.data.management-api-key}' | base64 -d)" \
  localhost:8080/api/v1/customers
```

That `management-api-key` is the **operator key**: full access, for you and your sales tooling only. Each tenant's proxy gets its own **tenant key** instead. `deploy.sh` issues it on the first deploy and stores it in the Secret `smtp-proxy-<customer>-policy-api-key`. A tenant key can only read that customer's policy and SMTP user hashes. Until a policy is PUT to the API for that customer, the proxy uses the ConfigMap policy and logs one 404 warning.

Because lean proxies get their policy from the API, **SMTP AUTH is required on their submission port**, and only users created through `/api/v1/customers/<customer>/smtp-users` can send. Create at least one before pointing the customer's outbound mail at the proxy (see [SMTP AUTH users](../reference/management-api.md#smtp-auth-users)).

See [Management API keys](../reference/management-api.md#api-keys) for rotation.

## Configuration reference (`lean.env`)

| Variable | Default | Purpose |
|---|---|---|
| `AWS_REGION` | `us-east-1` | Region for every resource |
| `INSTANCE_TYPE` | `t4g.large` | 8 GiB is the floor. Non-Graviton types switch the AMI to x86_64 automatically. |
| `ROOT_VOLUME_GB` | `40` | Encrypted gp3 root volume. Holds Postgres, ClamAV signatures and images. |
| `BUDGET_EMAIL` | — | Budget alert recipient. If unset, no budget is created and `up` prints a warning. |
| `BUDGET_LIMIT_USD` / `BUDGET_FORECAST_USD` | `60` / `40` | Alert thresholds |
| `SUBNET_ID` | default-VPC subnet | Must be a *public* subnet |
| `CUSTOMER_ID` | — | Tenant ID, matching `^[a-z][a-z0-9_]{1,62}$` |
| `MAIL_HOSTNAME` | — | FQDN used for the SMTP banner and TLS cert; the MX target |
| `RELAY_HOST` / `RELAY_PORT` | — / `25` | The customer's upstream MTA (for example Exchange Online or Google) |
| `LE_EMAIL` | — | Let's Encrypt account email |
| `TLS_ENABLED` | `true` | Set to `false` until DNS points at the EIP |
| `IMAGE_REGISTRY` / `IMAGE_TAG` | `ghcr.io/lehaneya` / `latest` | Image source |
| `POLICY_FILE` | `policy-default.yaml` | Tenant policy. The default rejects malware and quarantines credit cards and SSNs. |
| `GHCR_USER` | — | Set only when using private GHCR images |
| `PORTAL_HOSTNAME` | — | Customer portal at `https://<it>/` (Phase 9f). Blank: no portal, port 443 stays closed |
| `PORTAL_OIDC_ISSUER_URI` | — | OIDC issuer for portal logins (e.g. the Cognito pool URL). Blank: logins off |
| `PORTAL_OIDC_CLIENT_ID` | — | The portal's public app client (no secret). Required when the issuer is set; also management-api's accepted audience |
| `PORTAL_OIDC_LOGOUT_URL` | — | Optional IdP logout endpoint (Cognito Hosted UI `/logout`) |

## Customer portal (lean)

With `PORTAL_HOSTNAME` set, `deploy` installs the `helm/portal` chart after the proxy. Traefik serves one host:

| Path | Goes to | Notes |
|---|---|---|
| `/` | the portal (nginx-unprivileged, read-only root) | SPA with deep-link fallback, CSP, HSTS, `config.json` from a ConfigMap |
| `/api`, `/admin` | management-api | `X-API-Key` is stripped here: keys work only in-cluster; the browser uses bearer tokens |

Same origin, so no CORS settings. HTTP redirects to HTTPS; cert-manager issues the certificate (`TLS_ENABLED=true`, DNS for `PORTAL_HOSTNAME` pointing at the EIP). `lean-up.sh` opens 443 on new and existing security groups when a portal is configured.

Identity provider setup (Cognito): an app client with **no secret**, authorization-code grant + PKCE, scopes `openid email profile`, callback `https://<PORTAL_HOSTNAME>/auth/callback`, sign-out URL `https://<PORTAL_HOSTNAME>/`. Customer users need a `customer_id` attribute in the token; operators belong to the `operators` group (see [Portal logins (OIDC)](../reference/management-api.md#portal-logins-oidc)).

## Private images

```bash
aws ssm put-parameter --name /smtp-proxy/lean/ghcr-token --type SecureString \
  --value <github PAT with read:packages>
echo 'GHCR_USER=<github-user>' >> deploy/aws-lean/lean.env
./deploy/aws-lean/lean-up.sh deploy
```

`host/deploy.sh` then creates a `ghcr-pull` Secret and attaches it to the namespace's default ServiceAccount.

## Memory budget (t4g.large, 8 GiB)

| Workload | Request | Limit | Notes |
|---|---|---|---|
| ClamAV | 1.5 GiB | 2.5 GiB | Runs with `ConcurrentDatabaseReload no`, so signature reloads don't double memory; scanning pauses for about 30 s per reload instead |
| Presidio | 768 MiB | 1.5 GiB | spaCy model |
| management-api, quarantine-service | 384 MiB each | 768 MiB each | `-XX:MaxRAMPercentage=70 -XX:+UseSerialGC` |
| smtp-proxy | 384 MiB | 1 GiB | |
| Postgres | 256 MiB | 512 MiB | `shared_buffers=128MB` |
| ghostunnel (TLS sidecars for ClamAV and Presidio) | 16 MiB each | 64 MiB each | Internal TLS; see [Internal TLS](../security.md#internal-tls) |
| k3s, traefik, cert-manager, OS | ~1.2 GiB | | `system-reserved` / `kube-reserved` are set in `user-data.sh` |

Check actual usage with `kubectl top pods -n smtp-prod` (k3s ships metrics-server).

## Backups and restore

There are two independent backups:

- **EBS snapshots.** DLM takes one daily and keeps 7. Each snapshot covers the whole node: Postgres data, ClamAV signatures and k3s state.
- **Logical dumps.** The `postgres-backup` CronJob runs at 05:30 UTC and writes `s3://<bucket>/backups/pg_dumpall-<timestamp>.sql.gz`, kept for 30 days.

To restore from a logical dump on the same or a fresh instance (after `deploy`):

```bash
./deploy/aws-lean/lean-up.sh shell
sudo -i
aws s3 ls s3://smtp-proxy-lean-<account>/backups/
aws s3 cp s3://smtp-proxy-lean-<account>/backups/pg_dumpall-<ts>.sql.gz /tmp/
kubectl -n smtp-prod scale deploy/management-api deploy/quarantine-service --replicas=0
gunzip -c /tmp/pg_dumpall-<ts>.sql.gz | kubectl -n smtp-prod exec -i postgres-0 -- psql -U smtp_proxy -d postgres
kubectl -n smtp-prod scale deploy/management-api deploy/quarantine-service --replicas=1
```

`pg_dumpall` output includes `CREATE DATABASE` statements. On a fresh instance, `postgres-init` already created `management_api` and `quarantine`, so drop them first or ignore the "already exists" errors.

To restore a whole node from a snapshot, create a volume from the snapshot and either swap it in as the root volume (*EC2 → Instances → Replace root volume*), or launch a new instance from an AMI registered from the snapshot.

**Test a restore at least once before you take your first customer.**

## Patching

- **OS.** `dnf-automatic` applies security updates daily. AL2023 pins each instance to a release version, so to pick up a new release run `dnf upgrade --releasever=latest` from the SSM shell, then reboot during a quiet hour.
- **k3s.** Re-run the installer with the same channel:
  ```bash
  curl -sfL https://get.k3s.io | INSTALL_K3S_CHANNEL=stable sh -s - server
  ```
  Your config in `/etc/rancher/k3s/config.yaml` is preserved.
- **ClamAV signatures** update automatically through freshclam (6 checks/day). **Images:** bump `IMAGE_TAG` and redeploy. The Presidio image is pinned in `k8s/13-presidio.yaml`; bump it deliberately.

## Limitations

- **One tenant on public :25.** k3s ServiceLB can bind host port 25 only once. A second tenant's `smtp-proxy-*` LoadBalancer Service will stay `Pending`. This is the same constraint [`costing.md`](../costing.md) §2 describes for the shared NLB: true multi-tenant MX on :25 needs recipient-domain routing, which isn't built yet (planned as the `smtp-router` front door, [roadmap](../roadmap.md) Phase 11b, #57). In the meantime, extra early tenants can use submission or relay on other ports: provision them through the API with their own `smtpPort`/`submissionPort` (see [Automated provisioning](../reference/management-api.md#automated-provisioning)) and open those ports with `lean-up.sh open-port <port>`.
- **No HA.** Reboots, patching and instance failures cause downtime. Sending MTAs queue and retry, normally for up to 5 days, so inbound mail is delayed, not lost.
- **Pods can use the instance role.** IMDS hop limit 2 is what lets quarantine-service and the backup CronJob reach S3 without static keys, so any pod on the node can get those credentials. The role is limited to one bucket and one SSM prefix. Don't run untrusted workloads on this node.

## Troubleshooting

| Symptom | Check |
|---|---|
| `deploy` hangs on "waiting for first-boot bootstrap" | In the shell: `sudo tail -100 /var/log/cloud-init-output.log` |
| ClamAV `OOMKilled` | `kubectl -n smtp-prod describe pod -l app=clamav`. Confirm `CLAMD_CONF_ConcurrentDatabaseReload=no` is set. If it is, raise the limit or move to `t4g.xlarge`. |
| ClamAV never becomes ready | `kubectl -n smtp-prod logs deploy/clamav`. The usual cause is the freshclam CDN rate limit (HTTP 429) after repeated fresh downloads. Signatures persist on the `clamav-db` PVC, so wait and it recovers. |
| smtp-proxy stuck `ContainerCreating` | Its TLS Secret doesn't exist yet. Run `kubectl -n smtp-prod get certificate,challenge`. DNS must resolve to the EIP and port 80 must be reachable, or redeploy with `TLS_ENABLED=false`. |
| `svclb-smtp-proxy-*` pod `Pending` | Host port 25 or 587 is already bound (a second tenant, or a host MTA such as postfix). Run `ss -ltnp \| grep -E ':25\|:587'`. |
| Relay or release times out | Outbound :25 is still blocked. Check the status of your AWS port-25 request. |
| quarantine-service S3 `AccessDenied` | The bucket name in `lean.env` must match the IAM policy. Re-run `./lean-up.sh up` to refresh the inline policy. |
