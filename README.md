# SMTP Mail Security Proxy

A SaaS-ready Java 25 SMTP security proxy that scans a customer's **inbound and outbound** mail for malware, PII/DLP and (as an optional AI add-on) business email compromise and outbound leaks, evaluates per-customer policies, and acts — reject, quarantine, tag-and-forward, or webhook alert. It also shows, per message, whether each SMTP hop it handles used post-quantum key exchange, and can enforce it. It is built to sit in front of Microsoft 365 and Google Workspace the way a secure email gateway does (in progress, see [below](#microsoft-365-and-google-workspace)).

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
                        ├──→ OpenNLP     (custom entity rules, optional)
                        └──→ AI gateway  (BEC, phishing, leaks, tone; optional add-on)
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

Each customer gets their own proxy pod with isolated configuration. ClamAV, Presidio and the AI gateway are shared stateless services called over K8s-internal DNS.

### AI inspection (optional add-on)

Tenants with the AI add-on get a second opinion from an LLM on top of the deterministic scanners:

- **Inbound:** business email compromise (CEO wire and gift-card requests, vendor bank-detail changes, payroll redirects, VIP display-name spoofing, lookalike domains) and phishing.
- **Outbound:** account takeover, source code, financial or proprietary data leaving the company, and tone, brand voice, pricing and claims checked against the tenant's own guidelines.
- **Cheap signals first:** the proxy computes pre-checks (lookalike domains, VIP display-name spoofing, Reply-To mismatch, free-mail senders, payment and gift-card wording, SPF/DKIM/DMARC from a trusted `Authentication-Results` header, and for outbound the tenant's proprietary terms and forbidden phrases) without the LLM and sends them as features. With `senderHistory` on it also adds who the tenant has corresponded with before and whether a known vendor's bank details changed, keeping only a fingerprint of the account (kind, country, last four).
- **One holder of provider keys:** the shared `ai-gateway` is the only service with LLM keys (Anthropic, Gemini or OpenAI). It redacts PII with Presidio before anything reaches the provider, and enforces each tenant's monthly token budget, which operators set in the portal.
- **Findings feed the normal policy:** `AI_FINDING` rules choose quarantine, tagging or webhooks per category and confidence. If the gateway can't answer, mail is delivered marked `X-SmtpProxy-AI: unscanned` (the default, `failMode: OPEN`), or held/deferred for tenants who choose `CLOSED`.
- **Measured:** a labelled golden set (`mvn -pl ai-gateway -am verify -Peval`) checks precision and recall per category against a real provider.

Details: [Policy: AI inspection](docs/reference/policy.md#ai-inspection) · [AI gateway reference](docs/reference/ai-gateway.md).

### Post-quantum TLS visibility

The proxy negotiates hybrid post-quantum key exchange (X25519MLKEM768, on Java 25) when the other side supports it, records what each hop actually used, and lets a tenant act on it. This protects against "harvest now, decrypt later" on the hops the proxy terminates or originates: sender → proxy (:25 and :587) and proxy → the customer's relay. It does not cover provider → final recipient, so it is not an end-to-end claim.

- **Seen per message:** the negotiated protocol, cipher and key-exchange group are read from the TLS 1.3 ServerHello (the JDK has no API for it), logged for each inbound session and relay hop, and counted in the metrics as `tls_kex_class=pqc|classical|none`. Quarantined messages show how they arrived (`tlsKexClass`, `tlsNamedGroup`).
- **Enforced per tenant:**
  - `requirePqcKeyExchange` on `relay` / `outboundRelay` offers only hybrid groups over TLS 1.3 and defers with 451 when the hop isn't post-quantum. Quarantine release honours it.
  - A `TLS_NOT_PQC` rule tags, quarantines or alerts on mail that arrived over classical TLS or plain text. It is weighed with the content rules and the stricter action wins, so it can't hide malware.
  - `tls.requireInbound` refuses plain text on :25.
- **Checked before enabling:** the portal's **Check post-quantum TLS** button probes the relay host first with hybrid-only TLS 1.3, then classically, and says what the host supports. It warns that Microsoft 365 relay hosts don't do post-quantum key exchange yet.
- **Planned:** a per-tenant PQC readiness report with a CSV export for auditors ([#84](docs/roadmap.md#12g--customer-pqc-readiness-p1--priority-2)), and NIST hybrid groups for Microsoft 365 hops (#87).

Details: [Security: Post-quantum TLS](docs/security.md#post-quantum-tls) · [Metrics](docs/reference/metrics.md#tls-key-exchange-post-quantum-readiness) · [Policy: Inbound TLS](docs/reference/policy.md#inbound-tls).

### Microsoft 365 and Google Workspace

The goal is for customers on Exchange Online or Gmail to put the proxy in front of their tenant like any secure email gateway, in both directions: inbound via MX → scan → hand-off to Microsoft or Google, and outbound via the provider's connector or routing rule → scan → back to the provider ("hairpin"), so SPF, DKIM and sending reputation stay with Microsoft or Google.

| Piece | State |
|---|---|
| Relay presents a client certificate (M365 ties connectors to a tenant by certificate); every message gets our `Received:` header | done |
| Spike: all four flows on test tenants, certificate naming, loop break | in progress ([runbook](docs/guides/spike-11a.md)) |
| Shared `:25` front door routing many tenants, connector-sourced outbound with tenant attribution, per-tenant certificates, ARC sealing | planned |
| Portal onboarding: Microsoft sign-in plus a generated Cloud Shell script, a Google Workspace wizard, and a live verifier | planned |

Plan and issues: [Roadmap, Phase 11](docs/roadmap.md#phase-11--microsoft-365-and-google-workspace-integration--planned--priority-1).

**Five components ship together:**

| Service | Port | Role |
|---|---|---|
| `smtp-proxy` | 25 / 587 / 8080 (metrics) | Netty SMTP server, scanner dispatch, policy enforcement |
| `management-api` | 8080 | Spring Boot REST API — policy CRUD, tenant management |
| `quarantine-service` | 8081 | Quarantine store (Postgres + S3), release/delete API |
| `ai-gateway` | 8443 | Shared LLM inspection service for the AI add-on; the only holder of provider keys |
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
| **Reference** | [Policy](docs/reference/policy.md) · [Configuration](docs/reference/configuration.md) · [Management API](docs/reference/management-api.md) · [Quarantine API](docs/reference/quarantine-api.md) · [AI gateway](docs/reference/ai-gateway.md) · [Metrics](docs/reference/metrics.md) |
| **Background** | [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Costing](docs/costing.md) · [Roadmap](docs/roadmap.md) · [History](docs/history/phases.md) |

Full index: [docs/README.md](docs/README.md).

---

## Repository layout

```
smtp-mail-proxy/
├── pom.xml                  # Parent: all dependency version pins
├── common/                  # Shared records, sealed interfaces, enums (no frameworks)
├── scan-pipeline/           # ClamAV, Presidio, Tika, OpenNLP and AI scan engines (+ BEC pre-checks)
├── policy-engine/           # YAML policy loader, rule evaluator, action dispatcher
├── smtp-proxy/              # Netty SMTP server + relay client
├── management-api/          # Spring Boot REST API: customers, policies, SMTP users, keys, provisioning
├── quarantine-service/      # Spring Boot quarantine store + release API
├── ai-gateway/              # Shared LLM inspection service, prompts, golden-set eval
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
