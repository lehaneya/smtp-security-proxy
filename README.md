# SMTP Mail Security Proxy

A SaaS-ready Java 25 SMTP security proxy that scans a customer's **inbound and outbound** mail for malware and PII/DLP, evaluates per-customer policies, and acts — reject, quarantine, tag-and-forward, or webhook alert.

## What It Does

The proxy sits on both sides of the customer's mail system. Mail from the internet to the customer (inbound) and mail from the customer's users or MTA to the internet (outbound) both go through the same scanners and policy engine before they are relayed:

```
 INBOUND                                   OUTBOUND
 [Internet sender]                         [Customer users / MTA]
        │ :25  (STARTTLS, no AUTH)                │ :587  (TLS, AUTH)
        └───────────────┬─────────────────────────┘
                        ↓
                 [SMTP Proxy]
                        │
                        ├──→ ClamAV      (malware / EICAR detection)
                        ├──→ Presidio    (PII: credit cards, SSNs, emails)
                        ├──→ Apache Tika (MIME type + attachment detection)
                        └──→ OpenNLP     (custom entity rules, optional)
                        │
                 Policy Engine   (rules can target INBOUND, OUTBOUND or ANY)
                        │
         ┌──────────────┼──────────────┬──────────────┐
         ↓              ↓              ↓              ↓
     REJECT(5xx)    QUARANTINE     TAG+FORWARD   WEBHOOK ALERT
                                       │
                 ┌─────────────────────┴─────────────────────┐
                 ↓ inbound                                   ↓ outbound
         [Customer MTA]                          [Smarthost → internet]
```

| Direction | Listener | TLS | Auth | Relays to |
|---|---|---|---|---|
| `INBOUND` (internet → customer) | `SMTP_PORT` (25) | STARTTLS | none | the customer's MTA: policy `relay`, else `SMTP_RELAY_*` |
| `OUTBOUND` (customer → internet) | `SMTP_SUBMISSION_PORT` (587) | implicit TLS | required when the policy comes from the management API (its SMTP users) or `SMTP_AUTH_CREDENTIALS` is set; see [SMTP AUTH users](docs/reference/management-api.md#smtp-auth-users) | the smarthost: policy `outboundRelay`, else `SMTP_OUTBOUND_RELAY_*`, else the inbound relay |

Every message in either direction is scanned. Policy rules apply to both directions unless they set `direction` (see [Direction-specific rules](docs/reference/policy.md#direction-specific-rules)), and metrics carry a `direction` label. Where relayed mail goes is set per tenant in the policy (see [Relay routing](docs/reference/policy.md#relay-routing)).

Each customer gets their own proxy pod with isolated configuration. ClamAV and Presidio are shared stateless services called over K8s-internal DNS.

**Four components ship together:**

| Service | Port | Role |
|---|---|---|
| `smtp-proxy` | 25 / 587 / 8080 (metrics) | Netty SMTP server, scanner dispatch, policy enforcement |
| `management-api` | 8080 | Spring Boot REST API — policy CRUD, tenant management |
| `quarantine-service` | 8081 | Quarantine store (Postgres + S3), release/delete API |
| `portal` | 3000 (dev-setup) / 443 | React + Fluent UI customer portal, served by nginx or S3 + CloudFront |

More detail: [Architecture](docs/architecture.md).

---

## Quick start

Requires Java 25 (25.0.5 or later), Maven 3.9 and Docker ([full prerequisites](docs/guides/development.md#prerequisites)).

```bash
mvn package -DskipTests
```

Then pick a setup:

| I want to… | Use | Guide |
|---|---|---|
| Work on the proxy, policy rules or relaying | `./deploy/local/run.sh up` + `proxy` | [Development guide](docs/guides/development.md#run-smtp-proxy-locally-no-k8s-required) |
| Run the whole product (portal included) and click around | `./dev-setup/dev.sh up` | [dev-setup/README.md](dev-setup/README.md) |
| Run the Kubernetes stack and the automated E2E suite | `./deploy/kind/e2e-test.sh` | [E2E tests on kind](docs/guides/e2e-kind.md) |
| Deploy to AWS | `deploy/aws-lean/lean-up.sh` or `deploy/aws/bootstrap-aws.sh` | [Deployment overview](docs/guides/deployment.md) |

---

## Documentation

| | |
|---|---|
| **Guides** | [Development](docs/guides/development.md) · [Local full stack (dev-setup)](dev-setup/README.md) · [E2E on kind](docs/guides/e2e-kind.md) · [Deployment overview](docs/guides/deployment.md) · [Lean](docs/guides/deploy-lean.md) · [EKS](docs/guides/deploy-eks.md) |
| **Reference** | [Policy](docs/reference/policy.md) · [Configuration](docs/reference/configuration.md) · [Management API](docs/reference/management-api.md) · [Quarantine API](docs/reference/quarantine-api.md) · [Metrics](docs/reference/metrics.md) |
| **Background** | [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Costing](docs/costing.md) · [Roadmap](docs/roadmap.md) · [History](docs/history/phases.md) |

Full index: [docs/README.md](docs/README.md).

---

## Repository layout

```
smtp-mail-proxy/
├── pom.xml                  # Parent: all dependency version pins
├── common/                  # Shared records, sealed interfaces, enums (no frameworks)
├── scan-pipeline/           # ClamAV, Presidio, Tika, OpenNLP scan engines
├── policy-engine/           # YAML policy loader, rule evaluator, action dispatcher
├── smtp-proxy/              # Netty SMTP server + relay client
├── management-api/          # Spring Boot REST API: customers, policies, SMTP users, keys, provisioning
├── quarantine-service/      # Spring Boot quarantine store + release API
├── portal/                  # React + Fluent UI customer portal
├── helm/                    # Helm charts: smtp-proxy, portal
├── deploy/local/            # Proxy-only local setup (Mailpit sinks, optional scanners)
├── deploy/kind/             # Local kind cluster for E2E testing
├── deploy/aws-lean/         # Lean AWS: single EC2 + k3s
├── deploy/aws/              # EKS + shared RDS + shared NLB (scale-out path)
├── deploy/provisioner/      # tenant-provisioner Job image
├── dev-setup/               # Whole stack in Docker Compose for manual testing
├── branding/                # Brand assets for the portal
├── reports/                 # E2E security report; per-run reports are generated (gitignored)
└── docs/                    # Guides, reference, architecture, costing, roadmap
```
