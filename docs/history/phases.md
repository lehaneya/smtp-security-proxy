# Implementation history: phases 1–9

> Finished phases, kept for their design notes. File paths and doc links are as they were at the time (for example `README.md` sections and `docs/deployment.md` have since moved under `docs/`). Open work is in [../roadmap.md](../roadmap.md).

## Context

SaaS Java 21 SMTP email security proxy. Intercepts inbound mail, scans for malware (ClamAV) and PII/DLP (Presidio + OpenNLP), evaluates per-customer policies, and acts: reject, quarantine, tag+forward, or webhook alert. Deployed per-customer via Kubernetes + Helm with shared ClamAV/Presidio scanning clusters.

## Architecture

```
[Inbound Mail] → [Netty SMTP Proxy :25/:587]
                        |
                        ├──→ mime4j (MIME parse) + Apache Tika (attachment type detection)
                        ├──→ ClamAV service (shared K8s, async CompletableFuture)
                        ├──→ Presidio NLP (shared K8s, async HTTP)
                        ├──→ OpenNLP custom rules (embedded)
                        ├──→ AI Gateway (shared, async HTTP) → LLM provider (Phase 10)
                        |
                     Policy Engine evaluates results
                        |
           ┌────────────┼────────────┬─────────────────┐
           ↓            ↓            ↓                 ↓
       Reject(5xx)  Quarantine  Tag+Forward       Webhook Alert
                        |            |
                        └────────────→ [Upstream MTA relay]
```

Per-customer deployment: each customer gets their own tiny proxy pod. ClamAV and Presidio are shared stateless services called over internal K8s DNS.

## Phase 1 — Core Passthrough Proxy ✅ COMPLETE

**Status: All 18 tests passing (16 unit + 2 integration)**

### What was built:
- [x] Parent POM with all module declarations and version pins
- [x] All 6 module POMs scaffolded (common, scan-pipeline, policy-engine, smtp-proxy, management-api, quarantine-service)
- [x] `common` module — all shared types:
  - `EmailEnvelope` record
  - `ScanResult` sealed interface (Clean, MalwareFound, PiiDetected, SuspiciousContent)
  - `PolicyAction` enum (REJECT, QUARANTINE, TAG_AND_FORWARD, WEBHOOK_ALERT, ALLOW)
  - `CustomerPolicy` record with nested config records
  - `PolicyRule` record with `RuleCondition` enum
  - `ScanEngine` interface
  - `SmtpProxyException`, `SmtpEnvelopeViolationException`
- [x] `smtp-proxy` module — working Netty SMTP proxy:
  - `SmtpProxyServer` — NioEventLoopGroup bootstrap, binds two ports (SMTP + submission)
  - `SmtpServerInitializer` — pipeline: IdleStateHandler → LineBasedFrameDecoder → session handler
  - `SmtpServerSessionHandler` — full RFC 5321 state machine (EHLO, MAIL FROM, RCPT TO, DATA, RSET, NOOP, QUIT, VRFY)
  - `SmtpEnvelopeValidator` — CVE-2025-59419 mitigation with 16 parameterized test cases
  - `SmtpRelayClient` — plain Java Socket relay with dot-stuffing (no Jakarta Mail)
  - `SmtpSession` / `SmtpSessionState` — per-connection mutable state
  - `ProxyConfig` — env-var driven configuration
  - `SmtpProxyApplication` — main() entry point
- [x] Integration test: Jakarta Mail client → proxy → GreenMail upstream
- [x] Structured JSON logging via logstash-logback-encoder

### Key files:
| File | Purpose |
|---|---|
| `pom.xml` | Parent POM, all version pins |
| `common/src/.../model/ScanResult.java` | Sealed interface — compiler enforces exhaustive matching |
| `common/src/.../model/CustomerPolicy.java` | Full policy model with nested config records |
| `common/src/.../engine/ScanEngine.java` | Contract for all scan engines |
| `smtp-proxy/src/.../SmtpServerSessionHandler.java` | Core SMTP state machine |
| `smtp-proxy/src/.../SmtpEnvelopeValidator.java` | CVE-2025-59419 mitigation |
| `smtp-proxy/src/.../SmtpRelayClient.java` | CVE-safe relay (no Jakarta Mail) |
| `smtp-proxy/src/.../ProxyConfig.java` | Env-var config reader |

### Design notes discovered during implementation:
- Netty's `io.netty.handler.codec.smtp` only ships **client-side** codecs (`SmtpRequestEncoder`, `SmtpResponseDecoder`). Server-side `SmtpRequestDecoder` / `SmtpResponseEncoder` do **not exist**. We use `LineBasedFrameDecoder` instead.
- DATA phase uses dot-unstuffing on inbound, dot-stuffing on outbound relay
- Blocking relay runs on a virtual thread; response is marshalled back to the Netty event loop via `ctx.executor().execute()`
- SMTP responses are written as raw `Unpooled.copiedBuffer()` bytes (no Netty SMTP response encoder available for server-side)

---

## Phase 2 — TLS + Additional Hardening ✅ COMPLETE

**Status: All 27 tests passing (16 Phase 1 + 4 TlsContextFactory + 5 TLS integration + 2 Phase 1 integration)**

### What was built:
- [x] STARTTLS handler for port 25: dynamically insert `SslHandler` into pipeline on `STARTTLS` command
- [x] Implicit TLS on port 587: add `SslHandler` in `SmtpServerInitializer` before line decoder
- [x] Self-signed cert generation for local dev (Netty `SelfSignedCertificate` + BouncyCastle)
- [x] cert-manager `Certificate` resource for K8s
- [x] Advertise `STARTTLS` in EHLO response capabilities (only when TLS not yet active)
- [x] Force re-EHLO after TLS handshake (RFC 3207 §4.2) — session reset to CONNECTED
- [x] STARTTLS rejected when TLS already active (503 response)
- [x] TLS unit tests: self-signed context creation, PEM path validation errors
- [x] TLS integration tests: STARTTLS upgrade + message delivery, implicit TLS delivery,
      STARTTLS capability advertisement before/after TLS, duplicate STARTTLS rejection
- [x] Fuzz test `SmtpEnvelopeValidator` with Jazzer — `SmtpEnvelopeValidatorFuzzTest` runs as JUnit5 regression by default; `JAZZER_FUZZ=1` exercised 57M mutations in 5 min with zero CR/LF/NUL/percent-encoded bypasses

### Key files created/modified:
| File | Purpose |
|---|---|
| `smtp-proxy/src/.../TlsMode.java` | Enum: NONE, STARTTLS, IMPLICIT |
| `smtp-proxy/src/.../TlsContextFactory.java` | Builds Netty SslContext from self-signed or PEM files |
| `smtp-proxy/src/.../ProxyConfig.java` | Added: tlsEnabled, tlsCertPath, tlsKeyPath, tlsSelfSignedDev |
| `smtp-proxy/src/.../SmtpServerInitializer.java` | Per-port TLS mode: implicit SslHandler or STARTTLS-ready |
| `smtp-proxy/src/.../SmtpServerSessionHandler.java` | STARTTLS command, EHLO capability, re-EHLO enforcement |
| `smtp-proxy/src/.../SmtpSession.java` | Added tlsActive flag |
| `smtp-proxy/src/.../SmtpProxyServer.java` | Separate initializers per port with correct TLS mode |
| `helm/smtp-proxy/templates/certificate.yaml` | cert-manager Certificate resource |
| `smtp-proxy/src/test/.../TlsContextFactoryTest.java` | 4 unit tests for SslContext creation |
| `smtp-proxy/src/test/.../SmtpTlsIntegrationTest.java` | 5 integration tests for STARTTLS + implicit TLS |

### Design notes:
- `SslContext` is shared across all channels (thread-safe); Netty creates per-connection `SslHandler` from it
- STARTTLS inserts `SslHandler` at pipeline position 0 (`addFirst`) — before idle + line decoder
- After TLS handshake, session state resets to CONNECTED (not EHLO_RECEIVED) — client MUST re-EHLO
- BouncyCastle (`bcpkix-jdk18on:1.80`) required for Netty self-signed cert on JDK 21+
- Production certs: PEM files from env vars `SMTP_TLS_CERT_PATH` / `SMTP_TLS_KEY_PATH`

---

## Phase 3 — Scan Pipeline ✅ COMPLETE

**Status: 42 tests passing (27 smtp-proxy + 13 scan-pipeline unit + 2 ClamAV Testcontainers skipped due to Docker API version mismatch)**

### What was built:
- [x] `ClamAvScanEngine` — connects to clamd via `clamav4j` INSTREAM protocol, returns MalwareFound or Clean
- [x] `PresidioScanEngine` — JDK HttpClient calling Presidio Analyzer REST API, parses JSON into PiiDetected
- [x] `TikaScanEngine` — `Tika.detect()` MIME type detection, blocks dangerous types (executables, scripts, disk images)
- [x] `OpenNlpScanEngine` — loads NER models via `NameFinderME`, detects person names and entities
- [x] `ScanOrchestrator` — `CompletableFuture.allOf()` with per-engine `orTimeout()`, fail-closed on timeout/error
- [x] `ScanPipelineConfig` — env-var driven config for all scan engine endpoints and timeouts
- [x] Wired `ScanOrchestrator` into `SmtpServerSessionHandler` (scan → log → relay flow)
- [x] Added `scan-pipeline` dependency to `smtp-proxy/pom.xml`
- [x] `SmtpProxyApplication` builds full scan pipeline from environment config
- [x] Testcontainers integration test for ClamAV with EICAR test file (`@EnabledIf` for Docker availability)
- [x] WireMock integration tests for Presidio (clean, PII detected, server error, empty body)
- [x] Unit tests for ScanOrchestrator (all-clean, mixed, timeout, failure, PII entities)
- [x] Unit tests for TikaScanEngine (plaintext, HTML, PE executable detection)

### Key files:
| File | Purpose |
|---|---|
| `scan-pipeline/src/.../ClamAvScanEngine.java` | ClamAV daemon client via clamav4j |
| `scan-pipeline/src/.../PresidioScanEngine.java` | Presidio REST API client (JDK HttpClient) |
| `scan-pipeline/src/.../TikaScanEngine.java` | MIME type detection + blocked type enforcement |
| `scan-pipeline/src/.../OpenNlpScanEngine.java` | NER-based entity detection |
| `scan-pipeline/src/.../ScanOrchestrator.java` | Parallel scan execution with timeout |
| `scan-pipeline/src/.../ScanPipelineConfig.java` | Env-var config for scan infra endpoints |
| `smtp-proxy/src/.../SmtpProxyApplication.java` | Updated: builds scan pipeline at startup |
| `smtp-proxy/src/.../SmtpServerSessionHandler.java` | Updated: scan → log → relay flow |
| `scan-pipeline/src/test/.../ScanOrchestratorTest.java` | 6 unit tests |
| `scan-pipeline/src/test/.../PresidioScanEngineTest.java` | 4 WireMock tests |
| `scan-pipeline/src/test/.../TikaScanEngineTest.java` | 3 unit tests |
| `scan-pipeline/src/test/.../ClamAvScanEngineIntegrationTest.java` | 2 Testcontainers tests (Docker required) |

### Design:
- Each engine receives `ScanRequest(EmailEnvelope, Path)` and opens its own `InputStream` for parallel streaming
- All engines run on `Executors.newVirtualThreadPerTaskExecutor()` via `CompletableFuture`
- Fail-closed: timeouts and errors produce `SuspiciousContent`, never silently pass
- Phase 3 scans and logs results but always relays — Phase 4 policy engine decides actions
- Presidio uses JDK `HttpClient` (not Apache HttpClient) — simpler, no extra dependency needed
- `wiremock-standalone` used for Presidio tests (WireMock 3.x Jetty 12 bundled)

---

## Phase 4 — Policy Engine + Actions ✅ COMPLETE

**Status: 60 tests passing (31 smtp-proxy + 14 policy-engine + 15 scan-pipeline)**

### What was built:
- [x] `PolicyYamlLoader` — Jackson `ObjectMapper` + `YAMLFactory` and JSON variant; auto-detects format from filename suffix
- [x] `PolicyEvaluator` — iterates rules in declaration order, first match wins; supports `condition`, `entities`, `confidenceBelow`; collapses `WEBHOOK_ALERT` to its `secondaryAction`
- [x] `PolicyDecision` record — resolved action + matched rule + scan results + webhook flag
- [x] `MessageRelay` / `QuarantineStore` — abstractions consumed by policy-engine, implemented by smtp-proxy
- [x] `InMemoryQuarantineStore` — process-local Phase 4 default (Phase 5 replaces with Postgres + S3)
- [x] `ActionDispatcher` — executes REJECT (configurable code/message), QUARANTINE, TAG_AND_FORWARD (header injection via relay), ALLOW; fires webhook when decision requests
- [x] `WebhookNotifier` — async JDK `HttpClient` POST with structured JSON payload; failures logged, never propagated
- [x] `PolicyHolder` — `AtomicReference<CustomerPolicy>` swapped at runtime
- [x] `PolicyRefreshService` — 60s poll loop with ETag conditional GET against management API; falls back to file reload when API URL is unset
- [x] `SmtpRelayClient.relay(envelope, dataFile, extraHeaders)` overload — header injection for TAG_AND_FORWARD
- [x] `SmtpClientMessageRelay` — adapter wiring `SmtpRelayClient` into the `MessageRelay` interface
- [x] `SmtpServerSessionHandler` — replaced "always relay" branch with policy evaluate + dispatch flow; falls back to passthrough when no policy is configured
- [x] `ProxyConfig` — added `policyFile`, `policyApiUrl`, `policyRefreshSeconds`, `quarantineDir`
- [x] `SmtpProxyApplication` — assembles policy engine + refresh service from config at startup
- [x] `PolicyEvaluatorTest` (7), `PolicyYamlLoaderTest` (1), `ActionDispatcherTest` (6)
- [x] `SmtpPolicyIntegrationTest` (4) — end-to-end exercise of REJECT, QUARANTINE, TAG_AND_FORWARD, ALLOW through the proxy with a stub scan engine

### Key files:
| File | Purpose |
|---|---|
| `policy-engine/src/.../PolicyYamlLoader.java` | YAML/JSON deserializer |
| `policy-engine/src/.../PolicyEvaluator.java` | Rule matching + decision |
| `policy-engine/src/.../PolicyDecision.java` | Resolved action record |
| `policy-engine/src/.../ActionDispatcher.java` | Executes the resolved action |
| `policy-engine/src/.../ActionOutcome.java` | SMTP code/message returned to session |
| `policy-engine/src/.../WebhookNotifier.java` | Async webhook POST |
| `policy-engine/src/.../MessageRelay.java` | Relay abstraction (impl in smtp-proxy) |
| `policy-engine/src/.../QuarantineStore.java` | Quarantine abstraction |
| `policy-engine/src/.../InMemoryQuarantineStore.java` | Phase 4 default quarantine impl |
| `policy-engine/src/.../PolicyHolder.java` | Atomic policy reference |
| `policy-engine/src/.../PolicyRefreshService.java` | 60s ETag-aware refresh loop |
| `smtp-proxy/src/.../SmtpClientMessageRelay.java` | Adapter to MessageRelay |

### Design notes:
- `WEBHOOK_ALERT` is a meta-action: the evaluator collapses it to `secondaryAction` (defaulting to ALLOW) and sets `fireWebhook=true` so the dispatcher fires the webhook plus the underlying action
- TAG_AND_FORWARD always emits `X-SmtpProxy-Scan: <summary>` in addition to the rule's configured `headerTag`
- `ActionDispatcher.dispatch()` returns an `ActionOutcome(smtpCode, smtpMessage)` that the session handler writes back; relay/quarantine `IOException` becomes `451 Local error` (temporary failure)
- `PolicyRefreshService` falls back to re-reading the local fallback file (e.g. mounted ConfigMap path) when no API URL is configured — keeps Phase 4 useful before management API exists
- Session handler tolerates a missing `PolicyHolder` (Phase 1/2 passthrough behavior preserved for tests that don't need policy evaluation)

---

### Policy YAML example:
```yaml
rules:
  - name: block-malware
    condition: MALWARE_FOUND
    action: REJECT
    rejectCode: 550
    rejectMessage: "Message rejected: malware detected"
  - name: quarantine-pii
    condition: PII_DETECTED
    entities: [CREDIT_CARD, NRP]
    action: QUARANTINE
    webhookAlert: true
```

---

## Phase 5 — Management API, Quarantine, Helm ✅ COMPLETE

### Management API tasks:
- [x] Spring Boot 3.4 application with `spring.threads.virtual.enabled=true`
- [x] Flyway migrations for `customer_policies` and `customer_policy_versions` tables
- [x] `PolicyController` — GET/POST/PUT/DELETE `/api/v1/policies/{customerId}`
- [x] `CustomerController` — tenant CRUD
- [x] Spring Security with API key authentication
- [x] springdoc-openapi for Swagger UI
- [x] Micrometer + Prometheus metrics endpoint

### Quarantine Service tasks:
- [x] Flyway migration for `quarantine_messages` table (UUID, customer_id, envelope, scan_results JSONB, status, storage_path, expires_at)
- [x] `QuarantineController` — list, view headers, release, delete
- [x] S3 storage via AWS SDK v2 `S3AsyncClient` (raw message bytes)
- [x] Release flow: fetch from S3 → re-inject via `SmtpRelayClient` → update status
- [x] `QuarantineExpiryScheduler` — hourly `@Scheduled` job that deletes expired S3 objects and marks rows DELETED (3 unit tests: happy path, S3 failure tolerance, no-op when empty)

### Helm Chart tasks:
- [x] `deployment.yaml` — proxy pod spec
- [x] `service.yaml` — ports 25, 587
- [x] `configmap-policy.yaml` — fallback policy
- [x] `certificate.yaml` — cert-manager Certificate
- [x] `hpa.yaml` — HorizontalPodAutoscaler (2–10 replicas)
- [x] `networkpolicy.yaml` — allow :25/:587 in, egress to ClamAV/Presidio only
- [x] `servicemonitor.yaml` — Prometheus scrape config
- [x] `values.yaml` — all customer-required fields
- [x] `helm lint` + `helm template` validation

### Observability tasks:
- [x] Micrometer counters: `smtp_messages_received_total`, `smtp_messages_rejected_total`, `smtp_quarantine_size_total`
- [x] Micrometer timers: `smtp_scan_duration_seconds` (per engine)
- [x] Structured JSON logging with `customerId`, `messageId`, `action` in every line (logstash-logback-encoder already configured)
- [x] Dockerfile for smtp-proxy (multi-stage temurin 21 → jre, non-root uid 1000, exposes 25/587/8080)

### Verification:
- [x] `kind` cluster E2E (clean message path): chart deploys, pod ready, swaks → mailhog upstream delivery confirmed, `/actuator/prometheus` exposes `smtp_messages_received_total{customer="e2e-test"}=1` and per-engine `smtp_scan_duration_seconds`
- [x] `swaks` EICAR body → smtp-proxy returns `550 Malware detected` (ClamAV scan, block-malware rule)
- [x] `swaks` with PII body (credit card) → `250 OK: Message accepted (held for review)`, quarantine API lists HELD message
- [x] Release via API → `200 OK`, message delivered to mailhog upstream, status=RELEASED
- [x] Delete via API → `204 No Content`, quarantine listing empty, S3 object removed

---

## Phase 6 — Cost-Driven Multi-Tenancy ✅ COMPLETE (2026-05-03)

Driven by [`costing.md`](../costing.md) §1: per-customer RDS dominated the bill at scale (41% / $1,398/mo at 100 customers). Collapsed to a single shared RDS Postgres with **schema-per-tenant** isolation (Hibernate `MultiTenancyStrategy=SCHEMA`) and bumped `cluster.yaml maxSize: 5 → 50` (which would have broken the autoscaler at any meaningful tenant count).

### What was built:
- `common/`: `TenantContext` ThreadLocal holder + `TenantIds` regex/schema-name validator
- management-api + quarantine-service: `SchemaMultiTenantConnectionProvider`, `TenantIdentifierResolver`, `TenantFilter` (extracts customerId from path), `TenantSchemaService` (CREATE/DROP SCHEMA + per-schema Flyway), `MultiTenantFlywayMigrator` (startup iterator), `TenantAdminController` (`POST/DELETE /admin/v1/tenants/{customerId}`)
- management-api owns cross-service lifecycle via `TenantProvisioningService` + `QuarantineAdminClient`
- `CustomerEntity` annotated with `@Table(schema = "public")` so the registry stays cross-tenant
- Flyway migrations split into `db/migration/shared/` (customers table) and `db/migration/tenant/` (per-tenant tables)
- `application.yml`: `spring.flyway.enabled=false`, `spring.jpa.hibernate.ddl-auto=none`, `hibernate.multiTenancy=SCHEMA`, HikariCP pool capped at 5
- `quarantine-service` ingest contract: `POST /api/v1/quarantine` → `POST /api/v1/quarantine/{customerId}` (smtp-proxy's `HttpQuarantineStore` updated)
- `QuarantineExpiryScheduler` iterates tenant schemas, runs sweep with each tenant's context, per-tenant try/catch
- `deploy/aws/bootstrap-aws.sh` split into `platform-up` (one-time: EKS, shared `db.t4g.small` RDS, shared S3, scanning) and `tenant-up` (per-customer: namespace, secrets, IRSA, calls admin API to create schema)
- `deploy/aws/cluster.yaml`: `maxSize: 5 → 50`
- `deploy/aws/irsa-policy.json`: scoped to per-customer S3 prefix `<bucket>/<customerId>/*` instead of full bucket

### Tenant ID format:
`^[a-z][a-z0-9_]{1,62}$` — Postgres identifier rules; hyphens rejected because they break unquoted `SET search_path TO tenant_acme-corp`.

### Verification:
- [x] `mvn test` clean — 93 tests pass (39 common + 19 policy-engine + 22 management-api + 13 quarantine-service)
- [x] `MultiTenancyIsolationTest` (Testcontainers + Postgres 16): row written under tenant A is invisible to tenant B's context
- [x] `QuarantineExpirySchedulerTest`: sweep iterates tenants, continues after one tenant throws (e.g. schema dropped mid-sweep)
- [x] `HttpQuarantineStoreTest`: customerId in path, NOT in body
- [x] `TenantFilterTest`-style coverage: 400 on invalid customerId format, context cleared in `finally`

### Operational thresholds (documented in README):
- `db.t4g.small` (~85 max_connections) covers ~5–15 customers; resize to `db.t4g.medium` at ~15
- Add RDS Proxy (~$22.50/month) at ~50 customers — schema-per-tenant requires session-mode pooling, transaction-mode pgBouncer is unsafe
- Postgres handles ~500–1,000 schemas before planner performance degrades on `pg_class` scans

### Cost savings:
At Scale (100 customers), $1,398/mo per-customer RDS → $84/mo shared (db.t4g.large + RDS Proxy at that point) = **~$1,131/mo saved ($13,572/yr)**.

---

## Phase 7 — Shared NLB Ingress ✅ COMPLETE (2026-05-03)

Driven by [`costing.md`](../costing.md) §2 / Cost Optimization #4. Default `service.type: LoadBalancer` was provisioning one NLB per tenant namespace — ~$4.40/mo each, ~$438/mo at 100 tenants. Replaced with a single cluster-level NLB plus per-tenant target groups bound via AWS Load Balancer Controller.

### What was built:
- `helm/smtp-proxy/values.yaml`: default `service.type: LoadBalancer → ClusterIP`; new `targetGroupBinding` block (`enabled`, `smtpTargetGroupArn`, `submissionTargetGroupArn`)
- `helm/smtp-proxy/templates/targetgroupbinding.yaml`: renders `elbv2.k8s.aws/v1beta1 TargetGroupBinding` for SMTP and submission ports when enabled, with `helm.fail` guards on missing ARNs
- `deploy/aws/bootstrap-aws.sh`:
  - `aws_lb_controller_up` — installs IRSA + the AWS Load Balancer Controller Helm chart (kube-system)
  - `shared-nlb-up` / `shared-nlb-down` — provisions/tears down one NLB per cluster (`SHARED_NLB_NAME=smtp-proxy-shared`)
  - `tenant-tg-up` / `tenant-tg-down` — creates per-tenant target groups (`smtp-proxy-<id>-smtp` and `-submission`), the corresponding NLB listeners, and prints the helm `--set` values to bind the chart
  - Tenant port assignment: `SMTP=2500+2N`, `submission=2500+2N+1`, where `N` is `cksum % 1000` of the customerId (override with `TENANT_PORT_INDEX_<ID>`)
- README: new "Shared NLB ingress (cost optimization)" section with the run-order and helm install snippet

### Routing model:
NLB listeners are port-keyed at L4 — there is no IP-based listener routing. Each tenant therefore gets a stable port pair on the shared NLB, and the customer's MX record points to the NLB DNS plus that port. Single-tenant or non-AWS deployments can still set `service.type=LoadBalancer` to keep the per-release cloud LB.

### Verification:
- [x] `helm lint helm/smtp-proxy` clean
- [x] `helm template` with defaults renders `Service` as `type: ClusterIP` (no per-tenant LoadBalancer)
- [x] `helm template --set targetGroupBinding.enabled=true --set ...smtpTargetGroupArn=... --set ...submissionTargetGroupArn=...` renders both `TargetGroupBinding` resources with correct port + ARN
- [x] `helm template --set targetGroupBinding.enabled=true` (without ARNs) fails fast with the required-ARN message
- [x] `bash -n bootstrap-aws.sh` clean

### Cost savings:
At Scale (100 tenants), per-tenant NLBs $438/mo → shared NLB $32.85/mo + ~$0 listener fees = **~$405/mo saved ($4,860/yr)**, slightly above the costing.md estimate because tenant target groups themselves are free.

---

## Phase 8 — Management API Completeness ✅ COMPLETE (2026-12-04)

Driven by a review of `management-api/` (2026-12-03) against what smtp-proxy, scan-pipeline and quarantine-service actually read. The API stored policies and versions correctly, but **API-managed policy never reached the proxy** (fixed in 8a), one global key opened every tenant (fixed in 8b), several policy fields the API accepted had no effect (fixed in 8c), and some per-tenant settings could only be set through env vars or Helm (fixed in 8d). Policy history, rollback, dry-run validation, optimistic concurrency, audit and applied-version visibility were added in 8e.

**Status: 8a–8e complete, 297 tests** (47 common + 37 scan-pipeline + 46 policy-engine + 83 smtp-proxy + 63 management-api + 21 quarantine-service; quarantine-service not rerun for 8e, which doesn't touch it).
- Commits on `lean-aws-and-policy-hardening`: `874c327` (8a), `216f38c` (8b), `f7c35e0` (8c), `be6037b` (8d), `de77511` (8e)
- Next: Phase 9

### 8a — Fix config delivery ✅ COMPLETE (2026-12-03, `874c327`)
- [x] **The proxy now sends the API key on its policy fetch.** `PolicyRefreshService` takes an `apiKey` and sends it as `X-API-Key`, and logs a hint on 401/403. `ProxyConfig.policyApiKey` is read from `SMTP_POLICY_API_KEY`. Helm adds `smtp.policy.apiKey` / `apiKeySecretName` / `apiKeySecretKey`, rendered only when `smtp.policy.apiUrl` is set.
- [x] **YAML/JSON fixed.** `PolicyYamlLoader.parse(body, contentType)` reads JSON media types (`application/json`, `*+json`) as JSON and everything else as YAML. The proxy parses using the `Content-Type` the API serves.
  - *Decision:* the API still stores the policy **verbatim** instead of normalizing to JSON. That keeps customers' YAML comments and formatting for the portal, avoids dropping fields that are newer than the API's copy of the model, and still serves rows stored before this fix.
- [x] **PUT validates.** `PolicyController.validate()` parses with the same loader the proxy uses and returns 400 (text/plain, with line/column) on malformed bodies, an invalid `RelayConfig`, or a `customerId` that is missing or different from the URL. Nothing is stored on 400.
- [x] **Tests**
  - `PolicyDeliveryEndToEndTest` (management-api, Testcontainers): the real `PolicyRefreshService` against the running API. A YAML policy loads and the next poll gets 304, a JSON policy loads, and a wrong key loads nothing.
  - `PolicyControllerIntegrationTest`: +5 validation and content-type tests.
  - `PolicyRefreshServiceTest`: Content-Type → parser selection.

### 8b — Tenant-scoped auth ✅ COMPLETE (2026-12-03, `216f38c`)
- [x] **Two key types, both sent as `X-API-Key`** (`management-api/.../security/ApiKeySecurityConfig`):
  - **Operator key** (`management.api.key` / `MANAGEMENT_API_KEY`, `ROLE_ADMIN`): everything. It's the existing global key, so the kind e2e, bootstrap scripts and current tooling keep working unchanged.
  - **Tenant key** (`ROLE_TENANT`, format `smpk_` + 256-bit base64url): **only** `GET /api/v1/policies/{ownCustomerId}`. Everything else is operator-only, including policy writes, version history, customers, and `/admin/**`.
  - The operator key is compared in constant time (`MessageDigest.isEqual`).
- [x] **Key store:** shared migration `V2__tenant_api_keys.sql` (`public.tenant_api_keys`) stores only the SHA-256 of each key. Code is in the `apikey/` package: `TenantApiKeyEntity`, `Repository`, `Service`, and `Controller`.
  - `POST/GET /admin/v1/tenants/{id}/api-keys` and `DELETE …/{keyId}`.
  - The plaintext key is returned once, with `Cache-Control: no-store`. A key can only be issued for a tenant whose schema exists.
  - Several keys can be live at once, so rotation needs no downtime.
- [x] **Key handoff:** `deploy/aws/bootstrap-aws.sh tenant-up` and `deploy/aws-lean/host/deploy.sh` issue the key over `kubectl port-forward` (admin key passed via `-H @<(…)`, never in argv) and store it in a Secret. The Secret is created once and kept on reruns.
  - Lean now installs the proxy with `smtp.policy.apiUrl` + `apiKeySecretName`, so lean proxies pull from the API. The ConfigMap stays as the fallback.
- [x] **Create/delete ordering:** `CustomerController` provisions **before** saving a new row and deprovisions **before** deleting it. Provisioning is idempotent, so a quarantine-service failure returns 502 and a retry completes the job.
  - Before this, a failed provision left a customer row with no schema that was never retried, and a failed deprovision orphaned schemas.
  - `TenantProvisioningService.deprovision` deletes the tenant's keys first.
- [x] **Quieter polling:** `PolicyRefreshService` warns only when the API status changes (e.g. one 404 "no policy stored yet"), not on every poll.
- [x] **Tests:**
  - `TenantApiKeyIntegrationTest` (8): issue/list/revoke, own vs other tenant, writes/admin denied, revoked key denied while a second key keeps working, customer delete removes keys.
  - `CustomerProvisioningFailureTest` (2): retry after a quarantine-service failure on create and on delete.
  - `PolicyDeliveryEndToEndTest` now uses a tenant key, +1 test: another tenant's key loads nothing.
  - `@TestBean` stub instead of Mockito: Mockito/Byte Buddy can't instrument classes on JDK 25 dev machines.
- Not done: a `last_used_at` per key (would add a DB write per poll); key expiry dates.

### Design notes (8a/8b)
- **Policy bodies are stored verbatim, not normalized.** The API keeps exactly what was PUT, served with its original `Content-Type`; validation only parses it. Normalizing to JSON would delete customer YAML comments and silently drop fields newer than the API's copy of `CustomerPolicy`.
- **SHA-256, not bcrypt, for tenant keys.** The keys are 256-bit random values, so there's nothing to brute-force. A fast hash lets the auth filter look a key up by its hash in one indexed query.
- **`tenant_api_keys` has no foreign key to `customers`.** `bootstrap-aws.sh tenant-up` and the lean `deploy.sh` provision through `/admin/v1/tenants`, which creates the schema without a `customers` row. Deprovisioning deletes keys explicitly instead.
- **Provisioning goes before the row write, deprovisioning before the row delete.** Every step is idempotent (`IF [NOT] EXISTS` in both services), so returning 502 and letting the caller retry is enough; no saga/state column is needed.
- **Key handoff uses `kubectl port-forward`** from the operator's machine (EKS) or the host (lean), so a plaintext key never sits in a Job/pod spec. The admin key is passed to curl as `-H @<(…)`, keeping it out of `ps`.
- **Dev environment:**
  - Mockito/Byte Buddy can't instrument classes on JDK 25 (the project targets 21), so tests that need a fake bean use Spring's `@TestBean` with a stub subclass.
  - The quarantine-service LocalStack containers occasionally fail to start and pass on a rerun.
  - Build with `-am` when testing a single module, or Maven compiles against a stale installed policy-engine jar.

### 8c — Make declared policy fields real ✅ COMPLETE (2026-12-03)
These fields were in `CustomerPolicy` and the API accepted them, but nothing acted on them. They all work now.
- [x] **Presidio `entities` / `confidenceThreshold`.** `PresidioScanEngine` sends them as `entities` / `score_threshold` (left out when empty or 0). It also filters the response, and its local US_SSN check, with the same values, so an analyzer that ignores them still returns only what the policy asked for.
- [x] **Per-engine `timeout`.** `ScanOrchestrator.timeoutFor()` uses `scanning.<engine>.timeout` when it is set and positive, **capped at `SCAN_ENGINE_TIMEOUT_SECONDS`**. A customer can only shorten the operator's timeout, never hold sessions open longer. Tika has no timeout field.
- [x] **`quarantine.retentionDays`.** The evaluator copies the policy's `quarantine` block into `PolicyDecision`. `ActionDispatcher` passes `Duration.ofDays(n)` to `QuarantineStore.store(…, retention)`, and `HttpQuarantineStore` sends it as `retentionSeconds`. `0` or omitted means the service default. Values must be 0–3650; the cap also keeps the seconds within the service's `Integer`.
- [x] **`quarantine.adminNotificationEmail`: implemented, not removed.** The new `QuarantineNotifier` (policy-engine) emails a metadata-only notice: sender, recipients, rule, quarantine id and verdicts, never the content. It goes through the tenant's inbound relay, on a virtual thread after the SMTP reply, and a failed send is only logged.
  - The sender is the new `SMTP_NOTIFICATION_FROM` (Helm `smtp.notificationFrom`), default `postmaster@<SMTP_HOSTNAME>`.
  - Every interpolated value is flattened to one line, and the address is validated on load (`local@domain`, no whitespace, control characters, `<>` or `%`).
- [x] **Customer-level `webhook` block (`url`, `secret`).** A rule's `webhookUrl` overrides `webhook.url`. With a secret, `WebhookNotifier` adds `X-SmtpProxy-Timestamp` and `X-SmtpProxy-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + body)>`. The URL must be http(s). `toString()` on `WebhookConfig` and `PolicyDecision` redacts the secret.
- [x] **Tests:** 22 new, 238 total.
  - Presidio (4, WireMock): fields sent, omitted when unset, response filtered, SSN fallback filtered.
  - Orchestrator (2): policy timeout shortens the global one; cap and fallback rules.
  - Evaluator (2): webhook URL fallback/override and secret; quarantine block carried.
  - Dispatcher (2): retention passed and admin notified; defaults when unset.
  - `QuarantineNotifierTest` (3): content, header/line-injection safety, failure swallowed.
  - `WebhookNotifierTest` (3): signature verifies, unsigned without a secret, a fixed openssl vector.
  - Loader (4): webhook parse and redaction, bad URL, bad retention or email, blank email = none.
  - `HttpQuarantineStoreTest` (+1): `retentionSeconds`.
  - `SmtpPolicyIntegrationTest` (+1): end-to-end through the proxy. A quarantined message is held, the notice arrives at the tenant's relay, and the stored retention is 7 days.
- Not done: batching or a digest for notices (a burst of quarantined mail sends a burst of emails); webhook retries.

**Behaviour change to know about:** existing policies that set `confidenceThreshold` or `entities` now actually filter Presidio results. The bundled kind/local/lean policies still catch the e2e card and SSN cases: cards score 1.0, and the local SSN check scores 0.95.

### 8d — Move env-only config under the API ✅ COMPLETE (2026-12-03)
- [x] **Quarantine release routing.** Releases now go through the tenant's policy relay.
  - On each release, quarantine-service reads the tenant policy from the management API (`QUARANTINE_POLICY_API_URL`) and routes it with the new `common/.../relay/RelayRouter`, the same rules `SmtpClientMessageRelay` now delegates to. That covers `relay` / `outboundRelay`, port, and `useTls` / `requireStartTls`. `QUARANTINE_RELAY_*` and the new `QUARANTINE_OUTBOUND_RELAY_*` are the fallbacks.
  - 404 (no policy stored) falls back to the env relay with a warning. An API error or a bad policy returns **503 and keeps the message HELD**; the service never guesses a host.
  - **Least privilege instead of the admin key:** a new read-only **policy-reader key** (`MANAGEMENT_POLICY_READER_KEY`, `ROLE_POLICY_READER`) can only `GET /api/v1/policies/{any}`. quarantine-service holds it as `QUARANTINE_POLICY_API_KEY`.
  - Wired in kind (static dev key) and lean (SSM `policy-reader-key` → `lean-secrets`). `lean-up.sh deploy` now runs the idempotent `secrets_up`, so existing lean installs pick up the new secret. EKS has no service manifests in the repo, so the env vars are documented in `docs/deployment.md`.
- [x] **SMTP AUTH users.** New tenant migration `V3__smtp_users.sql` and the `smtpuser/` package, with bcrypt cost 10.
  - Operator only: `GET/POST /api/v1/customers/{id}/smtp-users`, `PUT …/{username}/password`, `DELETE …/{username}`. Omit the password and the API generates one and returns it once (`no-store`). Passwords must be 12 characters to 72 bytes; bcrypt would silently truncate anything longer.
  - Operator or the tenant's own key: `GET …/smtp-users/credentials` (usernames + hashes, ETag/304).
  - On the proxy, `SmtpUserRefreshService` polls that URL (derived from `SMTP_POLICY_API_URL`) with the tenant key. `SmtpAuthenticator` checks bcrypt **on a virtual thread**, off the Netty event loop, compares against a dummy hash for unknown users, and compares env credentials in constant time.
  - **Behaviour change:** when the proxy gets its policy from the API, AUTH is **always** required on submission. An empty user list means nobody can send, never an open relay. Before the first list loads, AUTH returns `454 4.7.0` (retry). `SMTP_AUTH_CREDENTIALS` still works alongside.
- [x] **Accepted domains.** `domains.inbound` / `domains.outbound` in the policy (`CustomerPolicy.DomainsConfig`): case-insensitive, `*.x` matches subdomains, validated on load.
  - Port 25 `RCPT TO` outside `inbound` → `550 5.7.1`.
  - Submission `MAIL FROM` outside `outbound` → `550 5.7.1`; `<>` is always allowed.
  - Empty or omitted accepts anything (backward compatible). The docs say to set `inbound` for every production tenant.
- [x] **Max message size.** `limits.maxMessageBytes` (`LimitsConfig`) lowers `SMTP_MAX_MESSAGE_BYTES` per tenant and can't raise it. The effective limit is advertised in EHLO `SIZE`.
- [x] **Found and fixed on the way:**
  - **The size limit was never enforced.** `SMTP_MAX_MESSAGE_BYTES` was only advertised. DATA now counts bytes and stops writing past the limit, answering `552 5.3.4` at the end of data. `MAIL FROM … SIZE=` over the limit is refused up front.
  - **ESMTP parameters were kept as part of the address.** `extractAddress("<a@b> SIZE=1")` returned the whole string, so real MTAs that send `SIZE=`/`BODY=` were relayed with a garbled `MAIL FROM`. That would also have broken the new domain checks. The address now ends at `>`.
    - The CVE-2025-59419 check still covers the whole parameter string: the new `SmtpEnvelopeValidator.validateParameters`.
  - **The null sender `MAIL FROM:<>` got 501.** Bounces couldn't pass through. It's accepted now, on MAIL FROM only.
- [x] **Tests:** 44 new, 282 total.
  - common: `CustomerPolicyDomainsLimitsTest` (5), `RelayRouterTest` (3).
  - policy-engine loader (+2): domains and limits YAML; a bad domain fails the load.
  - smtp-proxy: `SmtpAuthenticatorTest` (5) and `SmtpUserRefreshServiceTest` (3). `SmtpEnvelopeValidatorTest` (+2): parameters dropped, still injection-checked.
  - `SmtpTenantSettingsIntegrationTest` (9, real proxy over raw sockets):
    - inbound/outbound domains;
    - size advertised, `SIZE=` refused, oversize DATA refused and the session reusable;
    - the env ceiling;
    - `SIZE=`/`BODY=` not leaking into the relayed `Return-Path`;
    - bcrypt AUTH PLAIN/LOGIN, empty list admits nobody, `454` before load.
  - management-api: `SmtpUserIntegrationTest` (7): only hashes stored, generated password, reset/delete, validation and conflicts, ETag/304 and per-tenant isolation, tenant-key scope, policy-reader-key scope.
  - quarantine-service: `ReleaseRelayResolverTest` (5) and `QuarantineReleaseRoutingIntegrationTest` (3): released to the tenant MTA and not the env relay, 404 → env, API down → 503 + HELD and then a successful retry.
- Not done:
  - AUTH failure throttling or lockout (bcrypt cost is the only brake).
  - Binding an authenticated user to particular sender addresses.
  - Applying `domains.inbound` to the quarantine release path. Released mail already passed the RCPT check.

### 8e — API ergonomics ✅ COMPLETE (2026-12-04)
All operator-only; a tenant key still reads only its own current policy.
- [x] **Version bodies:** `GET /api/v1/policies/{id}/versions/{n}` serves that version's body with its original `Content-Type`, `ETag` and `X-Policy-Version`.
- [x] **Rollback:** `POST …/versions/{n}/restore` writes version n's body as a **new** version, so history is never rewritten. The body is validated again first: a version that no longer loads on today's proxy (e.g. stored before 8a validation) gets **409** and nothing is stored.
- [x] **Dry run:** `POST /api/v1/policies/{id}/validate` runs PUT's checks and stores nothing: 200 `OK`, or 400 with the same message PUT would give.
- [x] **Optimistic concurrency:** PUT, restore and DELETE honor `If-Match` (a list, `*`, strong comparison, so `W/` never matches). A mismatch returns **412** with the current `ETag`. Without `If-Match` writes stay unconditional (9c will require it from portal clients).
  - Writes moved into `PolicyService`: one transaction that takes `SELECT … FOR UPDATE` on the policy row before the check, so two writers can't both pass against the same ETag, and the current row and its history row commit together. Two *first-ever* writes for a tenant (no row to lock) race on the primary key; the loser gets 409.
- [x] **Audit:** tenant migration `V4__policy_version_audit.sql` adds `actor` and `restored_from` to `customer_policy_versions` (null on older rows). Both show up in `GET …/versions`.
  - The operator key is shared, so the actor is `operator`, or `operator:<name>` when the caller sends `X-Actor` (`[A-Za-z0-9._@+-]{1,100}`; anything else is ignored). Phase 9a's logins will record the token user (`ApiKeySecurityConfig.actorOf`).
  - (Migration is V4, not V3 as first planned: 8d took V3 for `smtp_users`.)
- [x] **Applied-policy visibility:** the proxy exports gauge `smtp_policy_version{customer}`. It shows the API's `X-Policy-Version` counter (bumped on every PUT/restore), or the file policy's `version` field when loaded from the ConfigMap, and 0 while none is loaded. A proxy below the API's current version hasn't picked up the latest change.
  - No API-side logging of stale `If-None-Match`: the next poll fixes it anyway, so it would only be noise.
- [x] **Tests:** 15 new.
  - `PolicyControllerIntegrationTest` (+12): version bodies, restore and `restoredFrom`, unknown version 404, restoring an invalid legacy version 409, dry run, stale `If-Match` 412 keeps the other writer's change, `*` and no-policy cases, weak tags, restore/DELETE `If-Match`, **8 concurrent writers with one ETag → exactly one 200**, actor recording, tenant key 403 on the new endpoints.
  - `PolicyServiceTest` (2): `If-Match` parsing.
  - `PolicyDeliveryEndToEndTest` (+1): the real `PolicyRefreshService` reports the API version, then picks up a restore.
  - `PolicyRefreshServiceTest`: a file policy reports its own version.
- Not done: `If-Match` on customer or SMTP-user writes; an `actor` on non-policy changes.

### Verification
- [x] Proxy loads a **YAML** policy PUT to the API with its API key; the next poll returns 304 (tenant key since 8b)
- [x] PUT of an invalid policy → 400 with the parse error; a mismatched `customerId` → 400
- [x] Tenant A's key → 403 on tenant B's policy and on `/admin/v1/**`
- [x] A quarantine release for tenant A goes to tenant A's policy relay, with STARTTLS when required (8d; `QuarantineReleaseRoutingIntegrationTest`, `ReleaseRelayResolverTest` for the REQUIRED TLS mode)
- [x] `quarantine.retentionDays: 7` → `expires_at` ≈ received + 7d (proxy sends `retentionSeconds: 604800`, which `QuarantineController` applies; 8c)
- [x] Webhook with `webhook.secret` carries a verifiable `X-SmtpProxy-Signature` (8c)
- [x] `RCPT TO` outside `domains.inbound` → 550 on port 25 (8d)
- [x] Submission with API-managed users: bcrypt AUTH works, and an empty user list admits nobody (8d)
- [x] Restore of v1 → new v3 with v1's body, picked up by the proxy; `smtp_policy_version` = 3 (8e)
- [x] Concurrent PUTs with the same `If-Match` → one 200, the rest 412 (8e)

---

## Phase 9 — Customer Portal Readiness 🔄 IN PROGRESS

Goal: a customer-facing web UI lets each customer configure **their own** service through this API. Provisioning customers and proxies stays an internal operation for the owner and sales team. **Customers never provision proxies.** The per-customer proxy pod model is kept.

**Status: 9a–9f complete** (385 Java tests in total, management-api 135 with `OpenApiExportTest`; portal 32 Vitest + 6 Playwright, plus 2 Playwright on kind). Next: Phase 10.
- Commits on `lean-aws-and-policy-hardening`: `ccbd3b2` (9a), `5774a7b` (9b), `3335276` (9c), `30dd6cf` (9d), `9786830` (9e)

**Branding:** initial assets in `branding/` (product name **AL Security**): the original `logo.png`, a trimmed logo, the square shield mark, a 512 px icon and `favicon.ico`, plus colours sampled from the logo (primary `#0166C9`, navy `#01224F`) for the 9f `BrandVariants` ramp. See `branding/README.md`.

### 9a — Two roles ✅ COMPLETE (2026-12-04, `ccbd3b2`)
- [x] **Operator** (owner and sales team): the operator key, or an OIDC login in the operator group (`cognito:groups` ∋ `operators`). Same rights either way, and the only role allowed to create or delete customers and proxies (`/admin/v1/**`, customer PUT/DELETE), list all tenants, and act on any tenant.
- [x] **Customer user**: OIDC login with a `customer_id` claim. Reads and writes only its own tenant: customer record (read), policy (read, PUT, validate, history, version bodies, restore; the policy also holds domains, limits and webhook settings) and SMTP users (list, add, reset, delete). Cannot create or delete customers or proxies, list tenants, use `/admin/v1/**`, or read the SMTP credential hashes.
  - *Decision:* policy **DELETE stays operator-only**: it would leave the tenant's proxy with no policy.
  - Quarantine for customer users arrived with the 9d pass-through; webhook "test send" with 9c.
- [x] **Resource server alongside the keys.** `spring-boot-starter-oauth2-resource-server`; logins are on only when `PORTAL_OIDC_ISSUER_URI` is set, and then `PORTAL_OIDC_AUDIENCES` is required (startup fails without it).
  - `security/ApiPrincipal` is a sealed type for every caller: `OperatorKey`, `OperatorUser`, `TenantKey`, `CustomerUser`, `PolicyReader`, `UnassignedUser`. `ApiKeySecurityConfig` is now `SecurityConfig`, with one `allow(...)` rule per endpoint.
  - `PortalJwtConfig`: issuer + expiry + audience-or-`client_id` validation (Cognito access tokens have `client_id`, no `aud`). Keys are fetched lazily, so startup doesn't need the IdP. The group wins over the claim; a token with neither, or a malformed `customer_id`, is `UnassignedUser` and allowed nothing but `/me`. Claim, group and username names are configurable (`PORTAL_OIDC_*`).
  - `TenantFilter` now runs after the bearer filter and refuses (403) a tenant-bound caller (tenant key or customer user) whose path names another tenant, before any tenant schema is touched. The per-endpoint rules check it again.
  - A request with both `X-API-Key` and a bearer token gets **400**: which identity wins would otherwise depend on filter order.
  - Invalid or expired tokens get 401 with `WWW-Authenticate`. Requests with no credentials still get 403 while logins are off.
- [x] **Audit:** operator logins record `operator:<username>`, customer users `user:<username>`; `X-Actor` is honoured only for the shared operator key.
- [x] **`GET /api/v1/me`** → `{role, customerId, username}` (`no-store`), so the portal picks its screens without decoding the token.
- [x] **Docs:** `docs/deployment.md` "Portal logins (OIDC)": env vars, and the Cognito settings that matter for safety (the tenant attribute must not be user-writable; a V2 pre-token-generation trigger copies it into the access token).
- [x] **Tests:** `PortalLoginIntegrationTest` (13), signing tokens with a local RSA key and the production validators:
  - customer user: own policy round trip, validate, versions, restore, own customer record, actor `user:alice@…` even with `X-Actor`; own SMTP users; 403 on credential hashes;
  - customer user: 403 on 10 endpoints of another tenant (and nothing changes there), and on customer list/create/update/delete, policy DELETE and `/admin/v1/**` (no customer gets created);
  - operator login: creates a customer, lists all, admin endpoints, actor `operator:bob@…`; the group wins over a customer claim;
  - no group or a bad claim (`../acme`) → `NONE`, 403 everywhere;
  - `/me` for customer, operator key, tenant key; tenant-key rules unchanged;
  - Cognito-style `client_id` with no `aud` accepted; wrong `aud`, wrong `client_id`, wrong issuer, expired, foreign signing key and garbage → 401;
  - key + bearer → 400; issuer without audiences fails startup.
  - Found on the way: a token with a non-matching `aud` and no `client_id` threw an NPE in the audience check (`List.contains(null)`); fixed.
- Not done: no deploy wiring of the `PORTAL_OIDC_*` env vars yet (no Cognito pool exists); that lands with 9f hosting.

### 9b — Automated provisioning (operator-only) ✅ COMPLETE (2026-12-04, `5774a7b`)
*Decision:* **management-api starts a one-shot Kubernetes Job** from a new `tenant-provisioner` image. This was chosen over calling Kubernetes and AWS from Java, which would mean re-writing the Helm chart as code and giving the API pod cluster-admin and IAM rights. It was also chosen over a Tenant CRD plus an operator, which would be another service to build and run. The Job reuses the chart and the tested script logic, and the broad rights live only in short-lived Jobs. Both targets are done: lean and EKS.
- [x] **API** (`deployment/` package, operator-only):
  - `PUT /admin/v1/tenants/{id}/deployment` takes `{hostname, relayHost, relayPort?, smtpPort?, submissionPort?}` and answers 202 `PENDING`.
  - `GET …/deployment` and `GET /admin/v1/deployments` show the status and the Job's last message.
  - `DELETE …/deployment` answers 202 `REMOVING`.
  - Shared migration `V3__tenant_deployments.sql`: settings, unique ports, status, `job_name`, attempt, `requested_by`, optimistic `row_version`.
  - Statuses are `PENDING` / `READY` / `FAILED` / `REMOVING` / `REMOVE_FAILED`, which 9e's operator view will show.
  - Only one Job per tenant at a time; anything else gets 409. A retry is the same request again: new attempt, new Job (`backoffLimit: 0`, `activeDeadlineSeconds` 30 min).
  - Inputs are validated: DNS hostname, relay host or IPv4, port ranges, both ports or neither. The Job script validates them again.
- [x] **Teardown on customer delete:** `DELETE /api/v1/customers/{id}` with a deployment starts the teardown and answers 202. Once the Job succeeds, the reconciler drops storage, revokes keys and deletes the row. A failure leaves `REMOVE_FAILED`, and the DELETE can be repeated. Without a deployment it behaves as before (204).
- [x] **Reconciler:** `@Scheduled` every 10 s while provisioning is on. It reads each running Job's status and container termination message. Updates are guarded by the Job name and row version, so a stale result never overwrites a newer attempt. A Job that disappears counts as failed.
- [x] **`KubernetesProvisioningJobs`:** JDK `HttpClient` against the API server with the pod's rotating ServiceAccount token. The CA is loaded on first use. No client library.
  - The Job is locked down: non-root UID 10001, no privilege escalation, all capabilities dropped, `terminationMessagePolicy: FallbackToLogsOnError`.
  - Settings reach it through a ConfigMap (`envFrom`) plus per-tenant env. The provisioner key comes from a Secret.
- [x] **Provisioner key** (`MANAGEMENT_PROVISIONER_KEY`, new `ApiPrincipal.Provisioner`): it can only `POST /admin/v1/tenants/{id}/api-keys`, to issue the key for the proxy the Job installs.
- [x] **`deploy/provisioner/`** has the Dockerfile (alpine with helm 3.14.4, kubectl, aws-cli, jq, the chart and lean values) and `provision.sh up|down` for `lean` and `eks`.
  - On error the script writes the failing step plus the log tail as the termination message, so the API shows why a run failed.
  - **Lean:** issues the tenant key once, then `helm upgrade --install` with the requested host ports. `down` uninstalls and deletes the key and TLS Secrets.
  - **EKS:** creates the namespace `smtp-<slug>`, copies the shared quarantine key, issues the tenant key, sets up tagged `spx-<port>` target groups and NLB listeners, then runs `helm upgrade --install` with the TargetGroupBinding. `down` reverses it. It refuses to adopt a target group or listener that belongs to someone else.
- [x] **Lean wiring:** SSM `provisioner-key` goes into `lean-secrets`. New `k8s/15-tenant-provisioner.yaml` (ServiceAccounts, a namespace Role each, ConfigMap). management-api gets `serviceAccountName` and `PROVISIONING_*` env with ports 25/587 reserved for the `lean.env` primary tenant. New `lean-up.sh open-port|close-port` for extra tenants' host ports. Image pull secrets are patched onto the new ServiceAccounts.
- [x] **EKS wiring:** `bootstrap-aws.sh provisioner-up|down` with an IRSA role from `provisioner-policy.json`. The policy allows only Describe, `spx-*` target groups that must be tagged on create, and listeners on the shared NLB. `tenant-provisioner.yaml` holds the ClusterRole, the API's Job-only Role and the ConfigMap.
- [x] **CI:** builds and pushes `tenant-provisioner` (multi-arch) and runs `shellcheck -S warning` on the script.
- [x] **Found and fixed on the way** (automated path only; `bootstrap-aws.sh tenant-up` is unchanged):
  - EKS `tenant-up` gave each tenant a **random quarantine key**, but quarantine-service only accepts its one shared key, so EKS proxies couldn't quarantine. The provisioner copies the shared key.
  - EKS `tenant-up` named namespaces `smtp-<customer_id>` and target groups `smtp-proxy-<id>-submission`. Underscores aren't valid in Kubernetes names, and target group names are capped at 32 characters.
  - The per-tenant IRSA role and `db-credentials` Secret that `tenant-up` creates are unused (the chart has no ServiceAccount or DB access), so the provisioner needs no IAM-write rights.
  - EKS ports came from a `cksum % 1000` hash, which can collide. The API now assigns the lowest free pair and stores it.
- [x] **Tests:** 17 new, management-api 93.
  - `DeploymentIntegrationTest` (10, with a fake Job runner):
    - provision → READY with the Job env;
    - 409 while running, and on customer delete while running;
    - FAILED → retry with attempt 2; a disappeared Job is FAILED;
    - port uniqueness and reserved ports;
    - 8 invalid inputs, including shell metacharacters, with no Job started;
    - a refused Job gives 502 + FAILED;
    - deployment DELETE keeps the customer;
    - customer DELETE: REMOVE_FAILED, then retry, then storage, keys and row gone;
    - provisioner key can issue keys and nothing else; tenant key gets 403.
  - `DeploymentServiceTest` (4): EKS lowest-free-pair allocation around used and reserved ports, ports exhausted, provisioning off, 63-character job names that stay distinct for long ids.
  - `KubernetesProvisioningJobsTest` (3, against a local HTTP server): manifest shape and security, bearer token, refusal text; RUNNING / SUCCEEDED + termination message / FAILED / NOT_FOUND.
  - `provision.sh` was dry-run with stub `kubectl`/`helm`/`curl`/`aws` (not committed): lean up/down/rerun; API 403; Helm timeout; bad input; EKS up/down; refusing another tenant's target group or listener. The key is sent from a file descriptor.
- Not done / not verified:
  - Not run on a real cluster or AWS (AWS verification is still deferred), and the provisioner image wasn't built locally.
  - shellcheck wasn't run locally; CI runs it.
  - The lean primary tenant is still installed by `deploy.sh`, not through the API.
  - No IAM or ELB cleanup for tenants created by the old `tenant-up`.
  - `/admin/v1/tenants/{id}` (storage only) is unchanged.

### 9c — Browser-facing API ✅ COMPLETE (2026-12-04, `3335276`)
- [x] **CORS** (`security/PortalCors`): `PORTAL_CORS_ALLOWED_ORIGINS`, a comma-separated list of exact origins, blank by default (no cross-origin calls).
  - Each entry must be a bare `http(s)://host[:port]`. `*`, wildcard hosts, paths, user info and queries fail startup.
  - Applies to `/api/**` and `/admin/**`. Methods GET/POST/PUT/DELETE; request headers `Authorization`, `Content-Type`, `If-Match`, `If-None-Match`. **`X-API-Key` is not allowed cross-origin**: keys stay out of browsers.
  - Exposes `ETag`, `X-Policy-Version`, `Location`, `Retry-After`. No credentials mode; max-age 1 h. Configured before authentication, so preflights are answered.
- [x] **JSON Schema** (`policy/PolicySchema`): generated by swagger-core from the `CustomerPolicy` records, so it can't drift from the model, then given what the records enforce in code.
  - Added: `required` customerId / upstreamHost; ranges for ports, retention days, confidence, sizes and rejectCode 400–599; `email`/`uri` formats; short descriptions for form labels.
  - A converter makes `Duration` an ISO-8601 string (`PT10S`); swagger described Jackson's Duration object.
  - Published in `/v3/api-docs`, switched to **OpenAPI 3.1** so component schemas are plain JSON Schema 2020-12, as `#/components/schemas/CustomerPolicy`. Policy GET, PUT and validate reference it for both `application/yaml` and `application/json`.
  - Also served standalone and public at `GET /api/v1/schemas/customer-policy` (`application/schema+json`, `$defs`, 5 min cache) for Monaco.
  - Unknown fields stay allowed, as the proxy ignores them.
- [x] **Structured 400s**: invalid policies get `application/problem+json`. The response has `detail` (the old text) and `errors: [{pointer, message, line?, column?}]`, where `pointer` is a JSON Pointer from Jackson's path (`/rules/0/action`; for a record whose constructor check failed, the block, e.g. `/quarantine`). 412, 428 and the restore 409 are problem details too.
  - `spring.mvc.problemdetails.enabled` in both services, so `ResponseStatusException`s (bad sort, bulk limits, bad filter values) render the same way.
- [x] **Preconditions for portal logins**: customer and operator *logins* must send `If-Match` (or `If-None-Match: *`) on policy PUT, restore and DELETE, else **428 Precondition Required**. Keys keep unconditional writes, so scripts and CI are unaffected.
  - New: `If-None-Match: *` on PUT/restore means create-only (RFC 9110). It is checked under the same row lock, and gives 412 with the current ETag when a policy exists. This is how the portal creates the first policy.
- [x] **Webhook test send** (`policy/WebhookTester`): `POST /api/v1/policies/{id}/webhook/test`, for operators and the tenant's own users.
  - Sends one sample payload shaped like a real alert, plus `"test": true`, to the **saved** policy's `webhook.url`. It is signed exactly as `WebhookNotifier` signs alerts.
  - Returns `{url, delivered, statusCode, error, signed, durationMs}`, never the receiver's body. 409 with no policy or no URL; 429 with `Retry-After` within `WEBHOOK_TEST_MIN_INTERVAL` (5 s) per tenant.
  - SSRF guard: a URL resolving to loopback, RFC 1918, link-local/metadata, CGNAT, multicast, reserved, ULA or IPv4-mapped/NAT64 forms of those is refused. Credentials in URLs are refused, redirects aren't followed, and timeouts are 5 s connect / 10 s total. `WEBHOOK_TEST_ALLOW_PRIVATE_ADDRESSES` lifts the check (development only).
  - Known gap: the check and the connection resolve DNS separately (rebinding); an egress NetworkPolicy is the backstop.
- [x] **List paging contract**, the same in both services: `spring.data.web.pageable` default 25, max 100, `serialization-mode: via-dto`. Controllers return `PagedModel`, i.e. `{content, page:{size, number, totalElements, totalPages}}`.
  - `SortAllowList` (one identical copy per service) maps API names to entity properties, answers 400 for anything else, and appends the id as a tie-breaker.
  - **Quarantine:** default `receivedAt desc, id desc`. Sortable: `receivedAt`, `expiresAt`, `sender`, `sizeBytes`, `matchedRule`.
    - Filters via a JPA `Specification` (`QuarantineFilter`), combined with AND: `status` (default HELD), `from`/`to`, `sender`, `recipient`, `rule`, `direction`, `q`. Substrings are case-insensitive with LIKE wildcards escaped. `direction=INBOUND` includes legacy rows with no direction, as release treats them.
    - Tenant migration `V3__quarantine_paging_index.sql`: `(status, received_at DESC, id)`.
    - Bulk `POST /{customerId}/release` and `/delete` take `{ids}` (1–100, deduplicated, order kept). Each id gets `{id, result, status, message}`, and one failure doesn't stop the rest. Single release/delete now share that code path, with unchanged status codes.
  - **management-api:**
    - `/customers` (default `customerId asc`; `q` on id or display name).
    - `…/versions` (`version desc, id desc`; sortable `version`, `createdAt`).
    - `…/smtp-users` (`username asc`; `q` on username).
    - **Breaking** from bare arrays. `deploy/kind/e2e-test.sh` and the README use `.page.totalElements`; no other `deploy/` script reads these lists. `…/smtp-users/credentials` stays a plain, complete array for the proxy.
  - The 9e audit log doesn't exist yet; it will use the same contract.
- [x] **Docs:** `docs/deployment.md` "Browser-facing API (portal)"; README quarantine API (paging, filters, bulk) and webhook test.
- [x] **Tests:** 25 new; 352 in total.
  - `QuarantinePagingIntegrationTest` (8, 60-row fixture):
    - default HELD, newest first, 25 per page, 3 pages;
    - JSON shape, with no `pageable` or top-level `totalElements`;
    - `size=1000` → 100;
    - `sort=storageKey` and a second bad sort field → 400 problem;
    - every allow-listed sort;
    - 9 rows with equal timestamps walked 4 per page: no gaps or duplicates, in id order;
    - each filter and AND, including literal `%`/`_` and bad status/instant values → 400;
    - bulk release (mixed released / not held / unknown / duplicate; GreenMail gets 2);
    - bulk delete, the 100-id cap, empty and bad ids, another tenant's id → NOT_FOUND.
  - `BrowserApiIntegrationTest` (11):
    - CORS: preflight allowed with the right headers, second origin, foreign origin 403, `X-API-Key` preflight 403, exposed `ETag`/`X-Policy-Version`;
    - schema: standalone document and the OpenAPI 3.1 refs;
    - problem details with pointers: enum, syntax, customerId, record check, array index;
    - 428 / create-only / 412 + ETag / If-Match for customer and operator logins; operator key still unconditional;
    - webhook test: signature verified at a local receiver, 500 and 302 reported, 409 cases, other tenant and tenant key 403;
    - paging, sort, `q` (literal `_`) and 400 on customers, versions and SMTP users; credentials unpaged; tenant key 403.
  - `WebhookTesterTest` (4): address classification incl. metadata, ULA, mapped and NAT64; URL refusals; per-tenant rate limit with a fixed clock; payload marker.
  - `PortalCorsTest` (2): accepted and refused origin forms.
  - Updated for the new list shape or 428: `CustomerControllerIntegrationTest`, `PolicyControllerIntegrationTest`, `SmtpUserIntegrationTest`, `PortalLoginIntegrationTest`, `QuarantineControllerIntegrationTest`.
- Not done / not verified:
  - No deploy wiring of `PORTAL_CORS_ALLOWED_ORIGINS` yet; it lands with 9f's CloudFront hosting (lean is same-origin).
  - kind e2e (`deploy/kind/e2e-test.sh`) was syntax-checked only, not run.
  - `/admin/v1/deployments` is still an unpaged array (operator-only, one row per tenant); page it with the 9e operator view if needed.
  - Webhook tests cover only the customer-level `webhook.url`, not per-rule `webhookUrl` overrides.
  - The proxy's live webhook delivery has no private-address guard (pre-existing); same SSRF class, but no response reaches the customer.

### 9d — One entry point for the UI ✅ COMPLETE (2026-12-04)
- [x] **Pass-through** (`quarantine/QuarantinePassThroughController` + `QuarantineGateway`): management-api serves quarantine-service's own paths, `/api/v1/quarantine/{customerId}` list, `/{id}`, `/{id}/headers`, `/{id}/release`, `DELETE /{id}`, bulk `/release` and `/delete`. Ingest is not passed through.
  - Allowed for operators (key or login) and the tenant's own customer users; tenant keys, unassigned logins and other tenants get 403 before anything is forwarded (`TenantFilter` now covers `/api/v1/quarantine/{customerId}/**` for its format and own-tenant checks). Customer must exist (404).
  - The browser never holds the quarantine key: management-api adds `QUARANTINE_API_KEY` and forwards to `QUARANTINE_ADMIN_URL` (already set in lean and kind). The bearer token is not forwarded.
  - The **raw query string** is passed on unchanged (page, size, sort, filters, repeated `sort`), and quarantine-service's status, body bytes, `Content-Type` (page object, bulk results, problem+json) and `Retry-After` come back as-is; other upstream headers are dropped. Every answer is `Cache-Control: no-store`.
  - Path parts are validated before forwarding: customer id by `TenantFilter`'s pattern, message ids as UUIDs. Bulk bodies are read with a 64 KiB cap (413).
  - Gateway errors as problem details: quarantine-service refusing **our** key (401/403) → 502, so the portal doesn't log the user out; unreachable → 502; slower than `QUARANTINE_PASS_THROUGH_TIMEOUT` (default `PT2M`, enough for a 100-message bulk release) → 504; no URL configured → 503. JDK `HttpClient`, redirects not followed.
  - Releases and deletes are logged with the actor (`user:…` / `operator:…`); a full audit log is 9e.
  - OpenAPI: documentation-only records (`QuarantineApiDocs`: `QuarantineMessagePage`, `QuarantineMessage`, `QuarantineHeaders`, `QuarantineBulkRequest`/`Response`) so 9f's generated client is typed. They mirror quarantine-service's records by hand.
- [x] **Headers view** (quarantine-service, needed for the 9f header drawer): `GET /api/v1/quarantine/{customerId}/{id}/headers` → `{id, headers: [{name, value}], truncated}`.
  - Reads only the first 64 KiB with a ranged S3 GET (`S3MessageStorage.fetchPrefix`), stops at the blank line, so the body is never returned. Unfolds continuation lines, keeps repeated fields in order, at most 500 fields; a partial last line is dropped and `truncated` set.
  - Values are UTF-8 as written; RFC 2047 encoded words are **not** decoded (left to the UI).
  - 404 for another tenant's or unknown id; 410 when the message is DELETED or its object is gone.
- [x] **Docs:** README "Quarantine API" (headers endpoint, corrected ingest path) and new "Through the management API"; `docs/deployment.md` "Browser-facing API (portal)".
- [x] **Tests:** 19 new; 371 in total.
  - `QuarantinePassThroughIntegrationTest` (7, stand-in quarantine-service that records requests):
    - list: raw query (incl. `%25`, repeated `sort`) arrives unchanged, quarantine key sent, no `Authorization`, body/`Content-Type` unchanged, `no-store`, internal headers dropped;
    - each endpoint reaches the same method and path; bulk body and `Content-Type` forwarded; 204 with no body; operator key works;
    - 404, 409, problem+json 400 and 503 + `Retry-After` come back as-is; upstream 401/403 → 502 problem;
    - customer user on another tenant (all 7 endpoints), tenant key, unassigned login → 403, no credentials → 401; ingest not routed; nothing forwarded;
    - non-UUID id, `..%2F` path, bad customer id → 400/4xx; unknown customer → 404; 64 KiB + 1 body → 413; nothing forwarded;
    - CORS preflight for DELETE from the portal origin; OpenAPI refs to `QuarantineMessagePage` and `QuarantineBulkRequest`.
  - `QuarantineGatewayTest` (4): not configured 503, unreachable 502, slow 504, base URL with a path prefix.
  - `MessageHeadersTest` (6): CRLF and bare LF, unfolding and repeats, UTF-8 and malformed lines, whole message without a body, cut-off prefix, field limit.
  - `QuarantineControllerIntegrationTest` (+2, LocalStack): headers unfolded without the body, other tenant / unknown 404, 410 after delete; a 2 MB message read from its start only, and a >64 KiB header section truncated at the last whole line.
- Not done / not verified:
  - Not run on a real cluster; kind e2e doesn't exercise the pass-through yet.
  - Released/deleted actions are only logged, not stored; the 9e audit log covers config changes and could take these too.
  - No per-user rate limit on bulk release through the API (quarantine-service has none either).
  - `QuarantineApiDocs` can drift from quarantine-service's records; there is no cross-module check.

### 9e — Portal visibility ✅ COMPLETE (2026-12-04, `9786830`)
- [x] **Audit log** (`audit/` package, shared migration `V4__audit_and_policy_sync.sql`, table `public.audit_events`): `occurred_at`, `customer_id` (no FK, so entries outlive the customer), `actor`, `action` (`AuditAction` enum name), `target`, `details` JSONB.
  - Recorded: customer create / update (only when a field changed) / delete / delete requested; policy update / restore / delete; SMTP user create / password reset / delete; API key issue / revoke; deployment apply / remove and the Job outcomes ready / failed / removed / remove failed (actor `system`); storage provision / deprovision through `/admin/v1/tenants/{id}`; quarantine release / delete through the 9d pass-through.
  - Local changes write the entry **in the same transaction** (policy writes inside `PolicyService`'s locked transaction; customer, SMTP-user and deployment writes wrapped in a `TransactionTemplate`), so a 412 or a failed write records nothing. The audit entity is `public`-qualified, so it can be written from a tenant's session.
  - Quarantine entries are written only when quarantine-service answered 2xx, after the fact; a failed audit write is logged and the upstream answer still returned. A bulk call is one entry: `details.ids` (only the RELEASED/DELETED ones), `requested`, a count per result; none when nothing succeeded.
  - `AuditService.currentActor()` is the one actor rule everywhere: `SecurityConfig.actorOf` plus `X-Actor` for the shared operator key (deployment actions now honor `X-Actor` too). `details` never holds passwords, hashes, keys or message content.
  - `GET /api/v1/customers/{id}/audit` (operators and the tenant's users; `TenantFilter` checks the id and own tenant) and `GET /admin/v1/audit` (operators, `?customerId=`). 9c paging; default `occurredAt desc, id desc`; sortable `occurredAt`, `action`, `actor`, `customerId`. Filters: `action` (repeatable), `actor` (substring, LIKE-escaped), `from`/`to`; `from >= to`, an unknown action or bad instant → 400.
- [x] **Applied policy version** (`policy/ProxyPolicySync`, `PolicyStatusService`, table `public.proxy_policy_sync`), no proxy change:
  - On a **tenant-key** policy GET, the proxy's `If-None-Match` is the ETag of the policy it loaded (`PolicyRefreshService` sets it only after a successful load). 304 → applied = current; 200 → applied = the ETag it sent (version looked up in history, newest with that ETag) and delivered = current. Portal, operator and policy-reader reads don't count.
  - JDBC upsert (`INSERT … ON CONFLICT`), written when applied/delivered changes, else at most every `POLICY_SYNC_TOUCH_INTERVAL` (PT2M) per tenant from an in-memory cache. Errors are logged, never fail the poll. Row dropped on deprovision.
  - `GET /api/v1/policies/{id}/status` (operators and the tenant's users, `no-store`): `{state, currentVersion, currentEtag, appliedVersion, appliedEtag, deliveredVersion, deliveredAt, lastPolledAt}`, state `NO_POLICY` / `NEVER_POLLED` / `OFFLINE` (`POLICY_SYNC_OFFLINE_AFTER`, PT10M) / `PENDING` / `UP_TO_DATE`. Matching is by ETag, so a restore of an older body counts as current once the proxy holds it.
- [x] **Operator tenant list:** `GET /admin/v1/tenants` (operators) pages customers with the `/customers` sort allow-list and `?q=`, adding `deployment` (status, hostname, ports, attempt, requestedBy, updatedAt, `hasMessage`; null without a row) and `policy` (the status above). `?deployment=` takes statuses and `NONE`, repeatable or comma-separated (JPA `Specification` with `EXISTS` subqueries); unknown → 400. Policy status costs one query per row in the tenant's schema (≤ 100 per page) plus one for all sync rows.
- [x] **Found and fixed on the way:** nothing pre-existing; `previousVersion` in the policy audit entry was first read after the entity was bumped (caught by the test).
- [x] **Docs:** `docs/deployment.md` "Portal visibility (audit log, applied policy, tenant list)" (action table, endpoints, states, env vars); customer-user row and provisioning table updated; README quarantine pass-through note; `application.yml` `management.policy-sync.*`.
- [x] **Tests:** 13 new; management-api 134.
  - `PortalVisibilityIntegrationTest` (6):
    - policy PUT (operator key + `X-Actor`, customer login), 412 records nothing, restore, DELETE; SMTP user create/reset/delete without the password in any entry; customer update and an unchanged PUT that records nothing; actors, targets, details;
    - access (other tenant, tenant key, customer user on `/admin`, no credentials, bad id) and every filter, paging and sort, 400s;
    - entries outlive a deleted customer;
    - deployment failed → retried → ready → customer delete → removed, with operator and `system` actors and a truncated Job message;
    - status through NO_POLICY → NEVER_POLLED → PENDING → UP_TO_DATE → PENDING → UP_TO_DATE, a portal read not counting, a restore matched by ETag, OFFLINE, access rules, row gone on delete;
    - tenant list: READY / none / FAILED rows, policy state, every filter, paging, 400s, 403 for customer users and tenant keys.
  - `ProxyPolicySyncTest` (3): writes only on change or after the touch interval, a failed write is retried and never thrown, `If-None-Match` parsing.
  - `QuarantineBulkAuditTest` (3) and `QuarantinePassThroughIntegrationTest` (+1): single and bulk entries, nothing for 409 or an all-failed bulk.
  - Updated: `DeploymentServiceTest` (constructor).
- Not done / not verified:
  - Not run on a real cluster; kind e2e doesn't exercise these endpoints.
  - No audit retention or pruning; no export.
  - A failed audit write for a quarantine action is only logged (the action already happened upstream).
  - API key issue is audited after the key is stored, not in one transaction.
  - `/admin/v1/deployments` is still an unpaged array; `/admin/v1/tenants` is the paged view.
  - Tenants polling only the ConfigMap stay `NEVER_POLLED`; their applied version is still only on the `smtp_policy_version` gauge.

### 9f — Portal UI (Fluent UI) ✅ COMPLETE (2026-12-04)

**What was built**
- `portal/`: Vite + React 18 + TS SPA on Fluent v9 with the brand theme (light/dark). Screens: overview, policy (form + Monaco raw tab), history (diff, restore), domains & limits, SMTP users, webhook (write-only secret, test send), quarantine (filters, header drawer at a deep link, bulk release/delete), audit log, and operator tenants/detail/audit.
- Policy documents: `YamlDocumentAdapter` (yaml `Document` + `keepUntouchedLines`, so untouched lines come back byte-for-byte) and `JsonDocumentAdapter`. Explicit convert dialog. Validate → PUT with `If-Match` (or `If-None-Match: *` to create). 412 opens a conflict dialog with a diff. Unsaved-changes guard.
- Typed client: `OpenApiExportTest` writes `management-api/target/openapi.json`; `npm run gen:api` → `src/api/schema.d.ts`; CI fails on drift. Doc-only annotations: Pageable as `@ParameterObject`, quarantine list params, SMTP-user `CreatedView` and webhook-test `Result` responses.
- Hosting: `portal/Dockerfile` (nginx-unprivileged, read-only root, CSP/HSTS/frame headers, SPA fallback, immutable assets, `no-cache` index/config). `helm/portal` (Traefik: `/` → portal, `/api/` `/admin/` → management-api with `X-API-Key` stripped, HTTP→HTTPS, cert-manager). Lean: `PORTAL_HOSTNAME` / `PORTAL_OIDC_*` in `lean.env`, chart in the bundle, SG 443, management-api OIDC env, `install_portal`. AWS: `bootstrap-aws.sh portal-up|portal-deploy|portal-down` (OAC bucket, response-headers policy, 403/404 fallback). CI: `portal` job (drift check, build, Vitest, Playwright), image built from that `dist/`, `portal-publish` to S3 on main, chart lint/render, shellcheck of the deploy scripts.
- kind: `16-mock-oidc.yaml` (mock OpenID provider), management-api `PORTAL_OIDC_*` env, `deploy/kind/portal-e2e.sh` + `portal/playwright.kind.config.ts`.

**Tests**
- 32 Vitest: adapter round-trips in both formats (one field changes only that field, comments/key order kept, block delete, unchanged save is identical), save / 412 / create-only / problem pointers / write-only secret, paging, config, RFC 2047.
- 6 Playwright + axe against the built `dist/` with a fake IdP/API (CI).
- 2 Playwright + axe on kind against the real stack (`portal-e2e.sh`): mock-OIDC sign-in; a form edit keeps the YAML comments and the proxy's `smtp_policy_version` goes up; 30 held messages paged, a page bulk-released and delivered to MailHog; header drawer via a reloaded deep link; releases in the audit log as the user.
- Lean ingress on local k3s (`rancher/k3s`, the same Traefik) with a header-echo stand-in for management-api: `/` and deep links serve the SPA with the headers, `config.json` rendered, `/api/` and `/admin/` routed with `X-API-Key` stripped and the bearer kept, `/apix` not routed to the API, HTTP 301 → HTTPS, HSTS over TLS.
- `mvn verify` (all modules) passes; shellcheck clean on `deploy.sh`, `lean-up.sh`, `bootstrap-aws.sh`, `provision.sh`, `portal-e2e.sh`.

**Bugs found and fixed:** a cleared form field moved its YAML key to the end of its block (now committed on blur); nav items didn't navigate; deep links were lost after sign-in (router now created after the callback); nested link inside a link (axe); Traefik matched `/api` as a string prefix (`/apix` reached the API), now `/api/` and `/admin/`; two shellcheck warnings in `bootstrap-aws.sh`.

**Not done / not verified**
- No real lean host, Cognito pool or CloudFront distribution has been used: no valid AWS credentials here (AWS verification deferred). `portal-up/-deploy/-down` are syntax- and shellcheck-clean only.
- `portal-e2e.sh` isn't run in CI (needs the kind stack).
- The main bundle is 1.3 MB (Fluent + router + query); Monaco (4 MB) is lazy-loaded. No code splitting per route yet.
- CloudFront hosting still needs `PORTAL_CORS_ALLOWED_ORIGINS` set on management-api by hand.

A single-page app in a new top-level `portal/` directory, built with npm rather than Maven so `mvn test` stays fast.

**Why Fluent UI.** The buyers are mail and IT admins who already work in the Microsoft 365 / Exchange admin center and will point Exchange Online connectors at this proxy, so a Fluent UI interface will feel familiar. Its admin components (DataGrid, Dialog, Drawer, TabList, MessageBar, Toast, Field) cover the screens needed. Accessibility is built in (WCAG, keyboard, high contrast), and theming works through tokens. MUI, Mantine and shadcn were considered; none fits this audience as well.

**Stack**
- [x] **Fluent UI React v9** (`@fluentui/react-components` + `@fluentui/react-icons`) on every screen. The only add-on is `@fluentui/react-datepicker-compat`, for the quarantine date filters. No v8 (`@fluentui/react`) and no second component library.
- [x] **Brand theme:** `createLightTheme`/`createDarkTheme` from our own `BrandVariants`, plus our logo and product name, so the portal doesn't look like a Microsoft service.
- [x] Vite + React 18 + TypeScript, React Router, TanStack Query (stores each policy's `ETag` next to its cached data for `If-Match`).
- [x] Typed client generated from the springdoc OpenAPI spec (`openapi-typescript` + `openapi-fetch`) and regenerated in CI, so the UI and API can't drift.
- [x] Auth: OIDC Authorization Code + PKCE (`react-oidc-context`, Cognito). The access token is kept in memory only, never in localStorage, and renewed silently. Operator routes are hidden unless the token has the operator role (9a).
- [x] Tests: Vitest + Testing Library; Playwright e2e on kind with an axe accessibility check.

**Policy editor: form + raw tab, keeps the stored format**
- [x] The form reads and writes through a document adapter chosen by the policy's `Content-Type`:
  - `YamlDocumentAdapter` wraps a `yaml` `Document`; `setIn`/`deleteIn` keep comments, key order and style.
  - `JsonDocumentAdapter` keeps key order and saves with `JSON.stringify(obj, null, 2)`.
  - **JSON policies can be fully edited in the form.**
- [x] Raw tab: Monaco in YAML or JSON mode, validated against the 9c JSON Schema for autocomplete and inline errors. If the raw text doesn't parse, the form tab is disabled until it's fixed.
- [x] The format never changes silently. The only way to switch is an explicit "Convert to YAML/JSON" action, which warns that YAML comments are lost when converting to JSON. New policies start from a commented YAML template.
- [x] Save flow: **Validate** (dry run), then PUT with `If-Match`. A 412 opens a conflict dialog that shows the diff against the current version.
- [x] Vitest round-trip fixtures in both formats:
  - editing one field changes only that field;
  - YAML comments and JSON key order survive;
  - an optional block can be deleted cleanly;
  - a save with no changes produces a body identical to the original.

**Paging in the UI (uses the 9c contract)**
- [x] Fluent v9 has no Pagination component, so build a shared `<Pager>`: First, Prev, "Page X of Y", Next, Last, plus a page-size dropdown (25/50/100), all labelled for screen readers.
- [x] `PagedDataGrid<T>` wraps the Fluent `DataGrid`. Sorting is done on the server and only on allow-listed columns, and the grid has loading, empty and error states.
- [x] `usePagedQuery` uses TanStack Query with `keepPreviousData`. Page, size, sort and filters live in the URL query string, so deep links, refresh and the back button work.
- [x] After a release or delete, refetch the page; if it is now empty, step back one page. Bulk selection covers the current page only, and the UI says so.

**Screens (MVP)**
| Screen | API |
|---|---|
| Overview: applied vs. current policy version, quarantine counts | 8e/9e, quarantine list |
| Policy: form + raw tabs, validate, save with If-Match | 8a/8e |
| Policy history: actor, view, diff, restore | 8e versions + restore |
| Domains & limits | policy form sections |
| SMTP users: add (generated password shown once), reset, delete | 8d |
| Webhook: URL, write-only secret, test send | policy `webhook` + 9c test endpoint |
| Quarantine: paged grid, filters, header drawer, bulk release/delete | 9c/9d |
| Audit log | 9e |
| Operator only: tenants, provisioning status, create/delete customer | 9b/9e |

**Hosting: one build, two targets**
- [x] One `dist/` artifact with no environment baked in. At startup it fetches `/config.json`, which holds the API base URL, the OIDC issuer and client id, the redirect URIs and the brand name. An empty base URL means same origin; an absolute one means cross-origin.
- [x] **S3 + CloudFront:**
  - Private bucket with Origin Access Control. CloudFront serves the SPA fallback (403/404 → `/index.html`) and sends CSP, HSTS and `X-Frame-Options` through a response-headers policy.
  - Cache: hashed assets immutable; `index.html` and `config.json` `no-cache`.
  - The API is cross-origin, so the 9c CORS list includes the CloudFront domain.
  - New `bootstrap-aws.sh` commands: `portal-up` / `portal-down`, and `portal-deploy` (`s3 sync` + invalidation).
- [x] **Lean k3s:**
  - nginx-unprivileged image containing the same `dist/`, with `config.json` mounted from a ConfigMap.
  - New `helm/portal/` chart. Traefik routes `/` to the portal and `/api` to management-api on the same host, so no CORS is needed. nginx sets the same security headers.
  - Wired into `deploy/aws-lean/host/deploy.sh`.
- [x] CI builds `dist/` once, pushes it to S3, and builds the container image from the same files.

**Verification**
- [x] `npm run build && npm test`; `helm lint`/`helm template helm/portal`.
- [x] Lean: the portal loads at `/` and calls `/api` with no CORS preflight (verified on local k3s with its Traefik; not on a real lean host).
- [ ] CloudFront: a deep link (`/quarantine/<id>`) loads through the fallback, and `curl -I` shows the security headers. (Not run: no AWS access; see Bugs and Verification.)
- [x] Playwright on kind:
  - log in as a customer user and edit the policy in the form; YAML comments are kept;
  - the proxy's `smtp_policy_version` goes up;
  - page through more than 25 quarantined messages and bulk-release a page;
  - axe check passes.
