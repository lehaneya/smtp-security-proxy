# EKS deployment

Use this path once revenue or contracts justify about $343/mo or more of fixed cost (see [`costing.md`](../costing.md) Starter/Growth/Scale).

## Prerequisites

- `aws`, `eksctl`, `kubectl`, `helm`, `jq`, `envsubst`, `curl`
- Kubernetes **1.35** (`deploy/aws/cluster.yaml`). Keep the cluster on a standard-support EKS version. Clusters left on an expired version are billed **$0.50/hr (~$365/mo)** for extended support.
- cert-manager, ClamAV and Presidio (installed by `platform-up`)
- Postgres for management-api and quarantine-service (the shared RDS from `platform-up`)
- management-api and quarantine-service deployed in `smtp-system`. `bootstrap-aws.sh` doesn't deploy these; `k8s/20-*.yaml` and `k8s/21-*.yaml` in the lean folder are a good starting point.

## Platform and tenants

[`deploy/aws/bootstrap-aws.sh`](../../deploy/aws/bootstrap-aws.sh) runs in two phases. `platform-up` runs once per environment and provisions:

- the EKS cluster
- the **single shared RDS Postgres instance** (`db.t4g.small`, single database `smtpproxy`)
- the shared S3 bucket
- cert-manager
- ClamAV and Presidio

`tenant-up` runs once per customer. It creates the Kubernetes namespace, the `db-credentials` Secret and the IRSA ServiceAccount, then calls the management-api admin endpoint that creates the tenant's Postgres schema. Finally it issues the tenant's own API key into the Secret `policy-api-key`. Set `MANAGEMENT_API_NAMESPACE` if management-api is not in `smtp-system`.

```bash
# One-time platform setup
LE_EMAIL=ops@example.com ./deploy/aws/bootstrap-aws.sh platform-up

# Per-customer onboarding (the schema is created automatically by management-api)
CUSTOMER_ID=acme MANAGEMENT_API_KEY=<...> ./deploy/aws/bootstrap-aws.sh tenant-up
```

Per-customer teardown: `CUSTOMER_ID=acme ./deploy/aws/bootstrap-aws.sh tenant-down`. Full teardown: `./deploy/aws/bootstrap-aws.sh platform-down --force`. Configurable environment variables are listed at the top of the script.

## Shared NLB ingress

The chart defaults `service.type` to `ClusterIP`, so installing it does **not** create an NLB per tenant. Per-tenant NLBs cost about $4.40/month each, or about $438/month at 100 tenants. Instead, all tenants share **one cluster-level NLB**, with each tenant's target group bound through [AWS Load Balancer Controller](https://kubernetes-sigs.github.io/aws-load-balancer-controller/) `TargetGroupBinding` resources.

Routing is **port-based**, because NLB listeners route by destination port, not destination IP. Each tenant gets a stable port pair: `SMTP=2500+2N` and `submission=2500+2N+1`, where `N` is derived from the customer ID.

> ⚠️ MX records cannot carry a port. Public MTAs always deliver to :25. Port-based routing therefore only works for controlled relay/submission senders. For true inbound MX, use a single :25 listener with recipient-domain routing (planned as the `smtp-router` front door, [roadmap](../roadmap.md) Phase 11b, #57), or per-tenant NLBs.

```bash
# One-time after platform-up
./deploy/aws/bootstrap-aws.sh shared-nlb-up

# Per-customer (run after tenant-up). Prints the helm --set values to use.
CUSTOMER_ID=acme ./deploy/aws/bootstrap-aws.sh tenant-tg-up
```

## Install the chart

```bash
helm upgrade --install smtp-proxy-acme ./helm/smtp-proxy \
  --namespace smtp-acme --create-namespace \
  --set customerId=acme \
  --set hostname=mail.acme.com \
  --set smtp.relay.host=mta.acme.com \
  --set smtp.relay.port=25 \
  --set smtp.scan.clamavHost=clamav.scanning.svc.cluster.local \
  --set smtp.scan.clamavPort=3310 \
  --set smtp.scan.presidioUrl=http://presidio-analyzer.scanning.svc.cluster.local:3000 \
  --set smtp.quarantine.apiUrl=http://quarantine-service.smtp-system.svc.cluster.local:8081 \
  --set smtp.quarantine.apiKeySecretName=quarantine-api-key \
  --set tls.enabled=true \
  --set tls.issuerRef.name=letsencrypt-prod \
  --set targetGroupBinding.enabled=true \
  --set targetGroupBinding.smtpTargetGroupArn=arn:aws:elasticloadbalancing:... \
  --set targetGroupBinding.submissionTargetGroupArn=arn:aws:elasticloadbalancing:... \
  --set-file smtp.policy.inline=./policies/acme.yaml
```

The container runs as non-root (UID 10001, all capabilities dropped). If it can't bind :25 or :587 in your runtime, set `containerPorts.smtp=2525` and `containerPorts.submission=2587`, as `deploy/aws-lean/values-lean.yaml` does. The Service still exposes 25 and 587.

Single-tenant or non-AWS deployments can set `service.type=LoadBalancer`, which creates one cloud load balancer per release.

## Key values

| Value | Description |
|---|---|
| `customerId` | Tenant identifier; appears in all metrics and logs |
| `hostname` | SMTP banner hostname (`mail.example.com`) |
| `smtp.relay.host` | **Required.** Upstream MTA that clean mail is relayed to |
| `smtp.scan.clamavHost` | ClamAV clamd hostname |
| `smtp.scan.presidioUrl` | Presidio analyzer base URL |
| `smtp.quarantine.apiUrl` | quarantine-service ingest URL |
| `smtp.quarantine.apiKeySecretName` | Kubernetes Secret containing the quarantine API key |
| `smtp.policy.apiUrl` | management-api policy URL for this customer (`…/api/v1/policies/<customerId>`) |
| `smtp.policy.apiKeySecretName` | Kubernetes Secret containing this customer's tenant API key (key `api-key`) |
| `tls.enabled` | Enable STARTTLS and the cert-manager certificate (default: `true`) |
| `autoscaling.enabled` | HPA with 2–10 replicas (default: `true`) |
| `networkPolicy.inClusterEgressPorts` | In-cluster ports smtp-proxy may reach (default: `8080, 8081, 3310, 3311, 3000, 3443, 8443`) |
| `networkPolicy.webhookEgress` | Egress for policy webhooks: `ports` (default `443`) to any address outside `exceptCIDRs` (RFC 1918, loopback, link-local, CGNAT) |
| `serviceMonitor.enabled` | Prometheus ServiceMonitor (default: `false`) |

Full reference: [`helm/smtp-proxy/values.yaml`](../../helm/smtp-proxy/values.yaml)

## Verify

```bash
kubectl -n smtp-acme get pods
kubectl -n smtp-acme logs deploy/smtp-proxy-acme | head -20
kubectl -n smtp-acme port-forward deploy/smtp-proxy-acme 8080:8080 &
curl localhost:8080/actuator/health
curl -s localhost:8080/actuator/prometheus | grep smtp_messages
```

## Portal hosting on S3 + CloudFront

The same `portal/dist` the image contains (CI builds it once) can be served from S3 instead:

```bash
# once (and again whenever the IdP or API origin changes: they go into the CSP)
PORTAL_API_BASE_URL=https://api.example.com PORTAL_OIDC_ISSUER_URI=https://cognito-idp.<region>.amazonaws.com/<pool> \
  [PORTAL_DOMAIN=portal.example.com PORTAL_ACM_CERT_ARN=arn:aws:acm:us-east-1:…] \
  ./deploy/aws/bootstrap-aws.sh portal-up
# every release: upload dist/ + config.json, invalidate
PORTAL_API_BASE_URL=… PORTAL_OIDC_ISSUER_URI=… PORTAL_OIDC_CLIENT_ID=… ./deploy/aws/bootstrap-aws.sh portal-deploy
# remove
./deploy/aws/bootstrap-aws.sh portal-down --force
```

- `portal-up` makes a private, encrypted bucket reachable only through CloudFront (Origin Access Control), a response-headers policy matching the nginx image (CSP, HSTS, `X-Frame-Options: DENY`, …), and 403/404 → `/index.html` for deep links.
- The API is on another origin here, so set management-api's `PORTAL_CORS_ALLOWED_ORIGINS` to the CloudFront (or `PORTAL_DOMAIN`) origin yourself.
- The IdP callback is `https://<portal origin>/auth/callback`.
- CI (`portal-publish`) runs `portal-deploy` on pushes to `main` when the repository variable `PORTAL_AWS_ROLE_ARN` (an OIDC-assumable role) and the `PORTAL_*` variables are set.
