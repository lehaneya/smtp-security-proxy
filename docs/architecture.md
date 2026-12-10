# Architecture

## Mail flow

The flow diagram is in the [README](../README.md#what-it-does).

| Direction | Listener | TLS | Auth | Relays to |
|---|---|---|---|---|
| `INBOUND` (internet → customer) | `SMTP_PORT` (25) | STARTTLS | none | the customer's MTA: policy `relay`, else `SMTP_RELAY_*` |
| `OUTBOUND` (customer → internet) | `SMTP_SUBMISSION_PORT` (587) | implicit TLS | required when the policy comes from the management API (its SMTP users) or `SMTP_AUTH_CREDENTIALS` is set; see [SMTP AUTH users](reference/management-api.md#smtp-auth-users) | the smarthost: policy `outboundRelay`, else `SMTP_OUTBOUND_RELAY_*`, else the inbound relay |

Every message in either direction is scanned. Policy rules apply to both directions unless they set `direction` (see [Direction-specific rules](reference/policy.md#direction-specific-rules)), and metrics carry a `direction` label. Where relayed mail goes is set per tenant in the policy (see [Relay routing](reference/policy.md#relay-routing)).

Each customer gets their own proxy pod with isolated configuration. ClamAV, Presidio and the [ai-gateway](reference/ai-gateway.md) (Phase 10) are shared services called over K8s-internal DNS; the ai-gateway authenticates each proxy by its tenant key and is the only holder of LLM provider keys.

## When no policy can be loaded

When `SMTP_POLICY_FILE` or `SMTP_POLICY_API_URL` is set but no valid policy has loaded, the proxy never relays mail unscanned. It stays up and does the following until a policy loads:

- **Defers mail:** answers `MAIL FROM` with `451 4.3.0 Policy unavailable, try again later`. Sending servers queue the message and retry, typically for 4–5 days.
- **Reports not ready:** `/healthz` returns 503, so in Kubernetes a rollout with a bad policy never takes traffic and the old pods keep serving.
- **Retries the load:** every `SMTP_POLICY_REFRESH_SECONDS`, from the API first and then the file.
- **Is visible:** `smtp_policy_loaded` is 0 and `smtp_messages_deferred_total{reason="policy_unavailable"}` counts the deferred messages.

Once a policy loads, mail flows again with no restart. After that, a failed refresh keeps the last good policy. Passthrough (relay everything) happens only when no policy source is set at all, which is meant for local development.

## Per-Customer Config Delivery

1. `CUSTOMER_ID` env var (Helm values) — bootstrap identity
2. `SMTP_POLICY_API_URL` env var — proxy fetches policy (and, since 8d, its SMTP AUTH users from `/api/v1/customers/{id}/smtp-users/credentials`) at startup, authenticating with its own read-only tenant key `SMTP_POLICY_API_KEY` (Helm `smtp.policy.apiKeySecretName`, issued by `tenant-up` / lean `deploy.sh`; Phase 8b)
3. Mounted ConfigMap at `/etc/smtp-proxy/policy.yaml` — fallback if API unreachable
4. `PolicyRefreshService` polls API every 60s with ETag conditional GET; the API validates on PUT and serves the policy verbatim with its `Content-Type`, which the proxy uses to choose the YAML or JSON parser (Phase 8a)

## Multi-tenancy model

All customers share **one Postgres database** (`smtpproxy`) on **one RDS instance**, isolated by **schema-per-tenant**:

- The `public` schema holds the cross-tenant `customers` registry.
- Each customer gets a schema named `tenant_<customerId>` containing its own copies of the per-tenant tables (`customer_policies`, `customer_policy_versions`, `quarantine_messages`).
- Hibernate is configured with `MultiTenancyStrategy=SCHEMA` and switches the connection's `search_path` per request, based on the customerId in the URL.
- Customer IDs must match `^[a-z][a-z0-9_]{1,62}$` so they map cleanly onto Postgres schema names.

Why this model: at 100 customers, a per-customer RDS approach costs about $1,398/month, versus about $92/month shared (see [`costing.md`](costing.md) §1). With schema-per-tenant, a tenant-context bug surfaces as "table not found" instead of silently leaking data across tenants, which is why it was chosen over Postgres Row-Level Security (RLS would have saved about $57/month at Scale tier, ~0.8% of the bill). A `TenantFilter` sets a ThreadLocal `TenantContext` from the path variable, which Hibernate's `CurrentTenantIdentifierResolver` reads. Per-tenant Flyway migrations run at startup against every existing schema. Removing a tenant is one statement: `DROP SCHEMA tenant_<id> CASCADE`.

**Operational thresholds:**

- `db.t4g.small` (about 85 max_connections) is sized for about 5–15 customers. Resize to `db.t4g.medium` at around 15.
- Add **RDS Proxy** (about $22.50/month) at around 50 customers. Schema-per-tenant connection state requires session-mode pooling.
- Postgres handles about 500–1,000 schemas per database before planner performance degrades. Revisit at that scale.

## Key Decisions

| Decision | Choice | Rationale |
|---|---|---|
| SMTP framework | Netty 4.1.x | Best throughput, full protocol control, CVE-patchable |
| Server-side SMTP | LineBasedFrameDecoder + custom handler | Netty's SMTP codec only ships client-side classes |
| Relay client | Plain Java Socket (virtual threads) | Avoids Jakarta Mail entirely (CVE-2025-7962) |
| Build tool | Maven multi-module | Widest ecosystem for Java libs involved |
| Java version | Runtime 25 (≥ 25.0.5), bytecode 21 | LTS; 25.0.5 backports hybrid X25519MLKEM768 TLS key exchange (JEP 527), on by default (Phase 12). Was 21 until then |
| Deployment | Per-customer K8s pod + Helm | Compliance isolation, simple SMTP routing |
| Scanning infra | Shared ClamAV + Presidio clusters | Stateless engines, efficient resource use |
| Customer config | REST management API + YAML/JSON policies | Self-serve via portal |
| Detection actions | Customer-configurable: reject, quarantine, tag+forward, webhook | Flexibility for SaaS customers |
| ClamAV client | own `ClamdClient` (INSTREAM) | Replaced clamav4j in Phase 12: it couldn't run over TLS and read clamd's reply with one unbounded `read` |
| Presidio client | JDK `java.net.http.HttpClient` | No extra HTTP lib needed, virtual-thread friendly |
| WireMock | `wiremock-standalone:3.9.2` | Standalone bundles Jetty 12 — avoids classpath conflicts |
| Management API auth | Operator key + per-tenant read-only keys (8b) + policy-reader key for quarantine-service (8d) | Proxies read only their own policy and SMTP user hashes; only owner/sales provision customers and proxies |
| SMTP AUTH users | bcrypt hashes in the tenant schema, verified on the proxy (Phase 8d) | No plaintext anywhere; the proxy keeps authenticating from its cached list if the API is briefly down |
| Policy storage | Verbatim body + Content-Type, validated on PUT (Phase 8a) | Keeps YAML comments; proxy parses by Content-Type |
| Policy timeouts / limits | Policy values can only tighten operator env values (Phase 8c/8d) | A tenant setting can't hold sessions or resources beyond what the operator allows |
| Portal UI library | Microsoft Fluent UI React v9 (`@fluentui/react-components`), custom brand theme (Phase 9f) | Familiar to M365/Exchange admins, accessible, themable with tokens |
| Portal stack | Vite + React + TS, TanStack Query, OIDC PKCE; one build for S3+CloudFront and lean k3s (Phase 9f) | Runtime `config.json`, no per-environment build |
| List endpoints | Spring `Pageable` + `VIA_DTO` `{content, page}`, size ≤ 100, sort allow-list (Phase 9c) | Stable JSON shape and deterministic pages for the portal |
| AI content inspection | Shared `ai-gateway` service behind a provider-neutral `LlmProvider` SPI (Anthropic, Gemini, OpenAI-compatible), JDK `HttpClient`, each provider's native structured output (Anthropic `output_config.format`, Gemini `responseSchema`, OpenAI `json_schema`); default `claude-sonnet-5-5` (Phase 10a) | Swap providers by config; provider keys live in one place, never in tenant namespaces; OpenAI-compatible adapter is the path to self-hosted models. Tenant keys are checked with management-api, which owns them |
| AI inspection failure mode | Per-tenant `failMode`, default **OPEN** (relay with `X-SmtpProxy-AI: unscanned`) (Phase 10) | AI checks are advisory; an LLM outage or spent budget must not quarantine all mail |
| AI data minimisation | The gateway, not the proxy, reduces each message to headers + text body, cuts it to a token cap and replaces PII in subject and body with typed Presidio placeholders; it **fails closed** (503) when Presidio is down (Phase 10b) | An older or misconfigured proxy can't send more; placeholders keep the signal ("new `<IBAN_CODE>`") without the value. Names, URLs and address headers stay, because impersonation and phishing are judged on them. A redaction outage falls to the tenant's `failMode` like any AI outage, never to sending raw text |
| AI inspection billing | Platform-held provider keys, per-tenant token metering, paid add-on tier with monthly budget (Phase 10) | Simple for customers; cost bounded per tenant |
| M365 / Google outbound delivery | Hairpin: scanned mail goes back to Exchange Online or Google's SMTP relay, which delivers it (Phase 11) | The customer's SPF, DKIM and sending reputation stay with the provider; we don't operate an internet-facing MTA. This is Microsoft's documented "email add-on service" pattern |
| Shared :25 | One `smtp-router` front door routes to tenant proxies: by RCPT domain, or by MAIL FROM domain for provider sources. The domain registry is DNS-verified, and client details are passed on with XCLIENT (Phase 11) | MX records and M365 connectors can only use :25; keeps one IP / one NLB listener for all tenants (Phase 7 cost model) |
| Connector attribution | A provider connection is tied to a tenant by `X-MS-Exchange-CrossTenant-Id` (M365) or a per-tenant secret header (Google) plus sender domain, never by source IP alone (Phase 11) | Every M365 / Google customer shares the providers' IPs; trusting the IP would make us an open relay for all of them |
| M365 onboarding | Read-only Microsoft sign-in (tenant ID, domains) and a generated script the admin runs in Cloud Shell; no standing access to customer tenants (Phase 11) | Exchange connectors are PowerShell-only. Holding Exchange admin rights in every tenant would make us a single point of compromise for all customers' mail |

## Library Versions (pinned in parent pom.xml)

| Library | Version | Artifact |
|---|---|---|
| Java | 25 (≥ 25.0.5: hybrid post-quantum TLS key exchange, JEP 527 backport) | — |
| Netty | 4.1.121.Final | `io.netty:netty-all` |
| Spring Boot | 3.4.4 | BOM import |
| Apache Tika | 3.1.0 | `tika-core` + `tika-parsers-standard-package` |
| Apache OpenNLP | 2.4.0 | `opennlp-tools` |
| AWS SDK v2 | 2.29.0 | BOM import |
| Testcontainers | 1.21.0 | BOM import |
| GreenMail | 2.1.2 | `greenmail-junit5` |
| WireMock | 3.9.2 | `org.wiremock:wiremock` |
| BouncyCastle | 1.80 | `bcpkix-jdk18on` |
| springdoc-openapi | 2.8.6 | `springdoc-openapi-starter-webmvc-ui` (2.6.0 broke `/v3/api-docs` on Spring 6.2; found in 9c) |
