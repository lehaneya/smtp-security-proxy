# QA test plan

**Last updated:** 2026-12-05

This page lists:
- what the product must do, and how each behaviour is tested;
- where the gaps are;
- what has to pass before a release.

Open bugs and verification items are tracked in [roadmap.md](../roadmap.md) and on the GitHub project **@SMTP-Proxy**; the [traceability table](#9-traceability) links them to test IDs.

**How to read the tables**

| Column | Values |
|---|---|
| Level | **U** unit · **I** integration (Testcontainers / GreenMail / in-process fakes, runs in `mvn verify`) · **E** end to end on kind or `dev-setup` · **P** performance · **M** manual |
| Priority | **P0** must pass for every release · **P1** next to automate · **P2** nice to have |
| Status | ✅ automated (the test is named) · ⚠️ partly covered · ❌ gap · 🐞 known bug (issue linked) |

## 1. Scope, environments and release criteria

**In scope.** The SMTP proxy (inbound :25, submission :587), the scan pipeline, the policy engine, the quarantine service, the management API, the portal, and the Helm charts. Phase 10 (AI inspection) is covered by the AI rows below; its own verification list is in the roadmap.

**Environments**
| Environment | Use | How |
|---|---|---|
| `mvn verify` | U + I on every push and PR (CI job `test`) | Docker is needed for Testcontainers |
| Portal CI | Vitest, Playwright against fakes, axe | CI job `portal` |
| `dev-setup/` | Manual and exploratory testing of the whole stack | `./dev-setup/dev.sh up`, then `samples` |
| `deploy/kind` | E2E on Kubernetes | `./deploy/kind/e2e-test.sh`, `portal-e2e.sh` |
| Lean k3s host | Release sign-off on AWS | Manual checklist (§8); not yet done (#24) |

**Entry criteria for a test cycle:**
- CI is green;
- `portal/src/api/schema.d.ts` matches the API;
- the images build.

**Exit criteria for a release:**
- every P0 case passes;
- no open Sev-1 or Sev-2 bug;
- the kind E2E passes;
- the performance baseline (§7) is within ±20% of the previous release.

**Severity**
| Sev | Meaning |
|---|---|
| 1 | Mail lost, mail relayed unscanned against policy, a cross-tenant data leak, an open relay, auth bypass |
| 2 | Wrong policy outcome, senders can't deliver, an operator can't release or delete |
| 3 | Degraded behaviour with a workaround |
| 4 | Cosmetic |

**Test tools:**
- `CapturingSmtpServer`: a byte-exact fake upstream that counts transactions;
- `RawSmtpClient`: sends exact bytes;
- `TestProxy`: a real proxy wired as in production;
- GreenMail, WireMock and JDK `HttpServer` fakes;
- Testcontainers (Postgres, LocalStack S3, ClamAV);
- Jazzer;
- JaCoCo (report only, see [Coverage](#coverage)).

## 2. SMTP protocol (SMTP)

| ID | Scenario | Expected | Lvl | Pri | Status |
|---|---|---|---|---|---|
| SMTP-01 | EHLO on :25, with and without TLS | `8BITMIME`, `SIZE n`, `PIPELINING`; `STARTTLS` only before TLS; no `AUTH` | I | P0 | ✅ `SmtpTlsIntegrationTest`, `SmtpAuthIntegrationTest` |
| SMTP-02 | EHLO on :587 | `AUTH PLAIN LOGIN` (when auth is required); implicit TLS | I | P0 | ✅ `SmtpAuthIntegrationTest`, `SmtpTlsIntegrationTest` |
| SMTP-03 | Extensions that are not implemented | `SMTPUTF8`, `CHUNKING`, `DSN` never advertised | I | P1 | ❌ |
| SMTP-04 | Command out of order (RCPT before MAIL, DATA before RCPT …) | `503` | I | P1 | ⚠️ indirectly |
| SMTP-05 | `NOOP` / `VRFY` / `RSET` / `QUIT` / unknown | 250 / 252 / 250 / 221 / 502 | I | P2 | ❌ |
| SMTP-06 | `MAIL FROM:<>` accepted, `RCPT TO:<>` refused | 250 / 501 | I | P1 | ⚠️ `SmtpTenantSettingsIntegrationTest` (null sender) |
| SMTP-07 | Address of 320 and 321 characters | accepted / `501` and connection closed | U | P1 | ✅ `SmtpEnvelopeValidatorTest` |
| SMTP-08 | `SIZE=` over the limit; body over the limit | `552 5.3.4`; body read to `.` first | I | P0 | ✅ `SmtpTenantSettingsIntegrationTest` |
| SMTP-09 | ESMTP parameters on MAIL/RCPT | stripped, not relayed | I | P1 | ✅ `SmtpTenantSettingsIntegrationTest` |
| SMTP-10 | **8-bit bytes that are not UTF-8** (Latin-1, `0x80`–`0xFF`) | relayed byte for byte | I | P0 | ✅ `SmtpDataFidelityIntegrationTest` (🐞 #49, fixed) |
| SMTP-11 | Dot-stuffing (`.`, `..`, `.x`) | round-trips exactly | I | P0 | ✅ `SmtpDataFidelityIntegrationTest` |
| SMTP-12 | Lines of 998 and 4000 bytes | unchanged | I | P1 | ✅ `SmtpDataFidelityIntegrationTest` |
| SMTP-13 | Line over 4096 bytes | today: connection closed with no reply. Decide whether to answer `500 5.5.2 Line too long` | I | P2 | ❌ |
| SMTP-14 | Bare LF inside the body | normalised to CRLF | I | P1 | ✅ `SmtpDataFidelityIntegrationTest` |
| SMTP-15 | Several messages in one session | each delivered whole | I | P0 | ✅ `SmtpDataFidelityIntegrationTest` |
| SMTP-16 | **New MAIL after a `451` at end of DATA**, with no RSET | `250`: the transaction already ended | I | P0 | ✅ `SmtpSessionResilienceIntegrationTest` (🐞 #50, fixed) |
| SMTP-17 | PIPELINING: MAIL, RCPT and DATA in one write | answered in order | I | P1 | ❌ |
| SMTP-18 | Commands pipelined after the final `.` while the scan runs (e.g. `.` + `QUIT`) | answered in order, after the DATA reply. *Suspected 503 today.* | I | P1 | ❌ |
| SMTP-19 | Idle for 300 s; slow-loris DATA | `421`, then closed | I | P2 | ❌ |
| SMTP-20 | STARTTLS: EHLO again afterwards, twice gives 503, on a no-TLS port gives 502 | as stated | I | P0 | ✅ `SmtpTlsIntegrationTest` |
| SMTP-21 | Plaintext pipelined after `STARTTLS` (CVE-2021-38371 class) | discarded, not run after the handshake | I | P0 | ⚠️ upstream side only (`SmtpRelayClientStartTlsTest`); add the server side |
| SMTP-22 | AUTH PLAIN (inline and two-step) and LOGIN; bad mechanism, bad base64, AUTH twice | 235 / 504 / 501 / 503 | I | P0 | ✅ `SmtpAuthIntegrationTest` |
| SMTP-23 | AUTH before the user list has loaded | `454 4.7.0` | I | P0 | ✅ `SmtpTenantSettingsIntegrationTest` |
| SMTP-24 | MAIL without AUTH on :587 | `530 5.7.0` | I | P0 | ✅ `SmtpAuthIntegrationTest` |
| SMTP-25 | Relay TLS modes: none, opportunistic, required (CA chain and hostname) | as configured | I | P0 | ✅ `SmtpRelayClientStartTlsTest` |
| SMTP-26 | Upstream rejects one RCPT of several | today the whole message gets `451`. Decide: partial delivery or reject | I | P1 | ❌ |
| SMTP-27 | Upstream answers `5xx` permanently | today `451`, so the sender retries for days. Decide whether to pass the 5xx on | I | P1 | ❌ |
| SMTP-28 | Relay routing order for inbound and outbound | policy → env, as documented | U | P0 | ✅ `RelayRouterTest`, `SmtpClientMessageRelayTest` |

## 3. Scanning and policy (SCAN, POL, AI)

| ID | Scenario | Expected | Lvl | Pri | Status |
|---|---|---|---|---|---|
| POL-01 | Decision table: every condition (MALWARE, PII, SUSPICIOUS, BLOCKED_MIME) × action (REJECT, QUARANTINE, TAG, WEBHOOK→secondary, ALLOW) × direction | the reply code and where the mail ends up (delivered, held, nowhere) match the table | U+I | P0 | ⚠️ `PolicyEvaluatorTest` (all combinations), `SmtpPolicyIntegrationTest` (one per action) |
| POL-02 | First matching rule wins; `entities`; `confidenceBelow`; nothing matches → allowed | as documented | U | P0 | ✅ `PolicyEvaluatorTest` |
| POL-03 | No policy loaded while a policy source is set | `451` at MAIL FROM; `/healthz` 503; never relayed | I | P0 | ✅ `SmtpPolicyIntegrationTest` |
| POL-04 | A bad refresh | last good policy kept | U | P0 | ✅ `PolicyRefreshService` via `PolicyDeliveryEndToEndTest` |
| POL-05 | Policy DELETEd in the API | today the proxy keeps the last one. Decide and document | I | P1 | ❌ |
| POL-06 | Unknown field or typo (`acton:`) | today ignored without a warning. Should PUT reject it? | U | P1 | ❌ |
| POL-07 | Engine section with no `enabled:` key | engine **off** (surprising). Document it or default to true | U | P1 | ❌ |
| POL-08 | `rejectCode` outside 4xx/5xx; CRLF in `rejectMessage` / `headerTag` | PUT refuses it | U | P1 | ❌ suspected gap |
| POL-09 | Domains: wildcards, `domains.outbound` on :587, a recipient outside `domains.inbound` on :25 | `550 5.7.1` | I | P0 | ✅ `SmtpTenantSettingsIntegrationTest` |
| POL-10 | `limits` can only tighten the operator values | as stated | U | P0 | ✅ `CustomerPolicyDomainsLimitsTest` |
| SCAN-01 | **Scanner down (error, hang) with a `SUSPICIOUS_CONTENT` rule** | `451 4.7.0`, never relayed | I | P0 | ✅ `ScanFailModeIntegrationTest` |
| SCAN-02 | Scanner down **without** that rule | `451 4.7.0`, never relayed (fail-closed), as documented in [policy.md](../reference/policy.md#scanning-quarantine-and-webhook-settings) | I, E2E | P0 | ✅ `ScanFailModeIntegrationTest`; kind `e2e-test.sh` scales ClamAV to 0 and back and retries until accepted (#53, fixed) |
| SCAN-03 | ClamAV: EICAR plain | `MalwareFound` | I | P0 | ✅ `ClamAvScanEngineIntegrationTest` |
| SCAN-04 | ClamAV: EICAR in a zip, a nested zip, base64 inside `message/rfc822`; an encrypted zip; a zip bomb | detected / suspicious; no OOM | I | P1 | ❌ |
| SCAN-05 | Presidio: card number / SSN in a plain, quoted-printable and base64 body, and in an attachment | detected. **Today raw MIME is sent, so encoded PII is missed** | I | P1 | ❌ known gap |
| SCAN-06 | Presidio false positives from header addresses | `EMAIL_ADDRESS` hits from `From:`/`To:` don't trigger rules that list other entities | U | P2 | ⚠️ |
| SCAN-07 | Tika: an executable disguised as a PDF, a double extension, nested, more than 1,000 parts, over `maxAttachmentBytes`, the policy blocklist | blocked / suspicious | U | P0 | ✅ `TikaScanEngineTest` |
| SCAN-08 | OpenNLP | runs only with `OPENNLP_MODEL_PATHS` | U | P2 | ❌ no test at all |
| SCAN-09 | Engine timeout from the policy is capped by `SCAN_ENGINE_TIMEOUT_SECONDS` | as stated | U | P0 | ✅ `ScanOrchestratorTest` |
| AI-01 | ai-gateway adapters (Anthropic, Gemini, OpenAI-compatible): valid verdict, non-JSON, schema break, category not enabled, refusal, timeout, 429 + `Retry-After`, 5xx, rejected or missing key | the documented error kind; reply text never in the error | U | P0 | ✅ `ProviderAdaptersTest` |
| AI-02 | Attachments, nested messages and non-text parts | never reach the provider; HTML reduced to text | U | P0 | ✅ `MessageTextExtractorTest` |
| AI-03 | Prompt order and cache prefix | instructions, then canonical tenant context, then the message; prefix bytes identical across messages; the email can't close its tag | U | P1 | ✅ `PromptBuilderTest` |
| AI-04 | ai-gateway tenant key: own key only, another tenant's / wrong / operator key refused, revoked within 60 s, management API down | 401, or 503 `KEY_CHECK_UNAVAILABLE`; never reaches the provider | U+I, E2E | P0 | ✅ `TenantKeyVerifierTest`, `InspectEndpointIntegrationTest`, kind `e2e-test.sh` |
| AI-05 | `/v1/inspect` end to end: bad requests, size caps, provider failures | 400 / 413 / 503 / 504 as documented | I | P0 | ✅ `InspectEndpointIntegrationTest` |
| AI-06 | Golden set against a real provider and model | meets `thresholds.yaml` | E | P0 before a model becomes the default | ⚠️ manual, `-Peval` (costs money; not in CI); redacted when `AI_PRESIDIO_URL` is set, always in the manual workflow |
| AI-07 | PII redaction: Presidio spans in subject and body → typed placeholders (email keeps its domain), code-point offsets, overlaps, local SSN pattern; Presidio error / timeout / bad answer | placeholders only reach the provider; failure → 503 `REDACTION_UNAVAILABLE`, provider never called, no text in errors | U+I, E2E | P0 | ✅ `PresidioRedactorTest`, `MessageMinimiserTest`, `InspectEndpointIntegrationTest`, kind `e2e-test.sh` |
| AI-08 | Token cap: `AI_MAX_INPUT_TOKENS`, request `maxInputTokens` lower only; PII at the cut | body cut to fit at a word boundary, `[body truncated]`; a number at the cut is redacted whole | U+I | P1 | ✅ `TokenBudgetTest`, `MessageMinimiserTest`, `InspectEndpointIntegrationTest` |
| AI-09 | Proxy end to end with a stub gateway: outbound leak (generic sender notice), inbound lookalike wire, VIP spoof from free mail, outbound account takeover (no notice), known vendor invoice, gateway error / timeout (fail-open), error (fail-closed: held by a `SUSPICIOUS_CONTENT` rule, else 451) | quarantine, webhooks, notices, 451 and `X-SmtpProxy-AI: unscanned` as in the policy reference | I | P0 | ✅ `AiInspectionIntegrationTest` |
| AI-10 | Sender history (#96): lookup, record, warm-up, purge, erase, access; full account numbers refused; only mail delivered without an AI finding recorded | as in the management API reference | U+I | P1 | ✅ `SenderHistoryIntegrationTest`, `AiScanEngineSenderHistoryTest`, `PaymentDetailsTest` |

## 4. Quarantine (Q)

| ID | Scenario | Expected | Lvl | Pri | Status |
|---|---|---|---|---|---|
| Q-01 | Ingest → list / get / headers → release → delete | as documented | I | P0 | ✅ `QuarantineControllerIntegrationTest` |
| Q-02 | Release routing: policy relay, then env; policy API down → `503`, stays HELD | as stated | I | P0 | ✅ `QuarantineReleaseRoutingIntegrationTest` |
| Q-03 | **Parallel releases of one message (single and bulk)** | delivered once; the rest get `409` | I | P0 | ✅ `ConcurrentReleaseIntegrationTest` (🐞 #51, fixed) |
| Q-04 | Relay fails during release | `502`, back to HELD, can retry | I | P0 | ✅ `ConcurrentReleaseIntegrationTest` |
| Q-05 | Delete of an already DELETED or RELEASED message | today succeeds again. Decide `409`? | I | P2 | ❌ |
| Q-06 | Expiry sweep, `retentionDays` from the policy | HELD past expiry → DELETED | U | P0 | ✅ `QuarantineExpirySchedulerTest` |
| Q-07 | S3 objects of RELEASED messages; S3 delete fails during expiry | today never removed / row still marked DELETED | I | P1 | ❌ suspected |
| Q-08 | Bulk: at most 100 ids, duplicates collapsed, a result code per id | as documented | I | P0 | ✅ `QuarantinePagingIntegrationTest` |
| Q-09 | Bulk actions have no rate limit | (#43) | I | P1 | 🐞 #43 |
| Q-10 | 25 MB message: proxy → base64 JSON → S3 | stored within the 10 s timeout | E | P1 | ❌ |
| Q-11 | API on a tenant that was never provisioned | `404`. **Today `500` (raw SQL error)** | I | P2 | 🐞 #55 |

## 5. Management API and portal (API, UI)

| ID | Scenario | Expected | Lvl | Pri | Status |
|---|---|---|---|---|---|
| API-01 | **Every endpoint × every caller** (operator key / login, own / other customer user, own / other tenant key, policy reader, provisioner, login with no role, anonymous) | only the documented callers get past 401/403 | I | P0 | ✅ `AuthorizationMatrixIntegrationTest` |
| API-02 | A new endpoint without a row in the authorization matrix | the build fails | I | P0 | ✅ `AuthorizationMatrixIntegrationTest#everyEndpointIsInTheMatrix` |
| API-03 | Policy `If-Match` / `412` / `428`; concurrent writes, exactly one wins | as documented | I | P0 | ✅ `PolicyControllerIntegrationTest` |
| API-04 | If-Match on customer and SMTP-user writes | not built yet (#26) | — | P2 | ❌ |
| API-05 | Validation: tenant ids, SMTP usernames, passwords of 12 characters to 72 bytes, `customerId` matches the URL | 400 with a pointer | I | P0 | ✅ `SmtpUserIntegrationTest`, `PolicyControllerIntegrationTest` |
| API-06 | Provisioning: PENDING → READY/FAILED, one Job per customer at a time, unique ports, `PROVISIONING_ENABLED=false` | as documented | I | P0 | ✅ `DeploymentIntegrationTest` |
| API-07 | Every write is in the audit log with its actor | as documented | I | P0 | ✅ `PortalVisibilityIntegrationTest`; known gaps #44 |
| API-08 | `QuarantineApiDocs` matches the quarantine-service records | contract check | U | P1 | ❌ #45 |
| API-09 | Webhook per-rule `webhookUrl` override | used instead of `webhook.url` | U | P1 | ❌ #45 |
| UI-01 | Sign-in (PKCE), token never in storage, routing by role | as documented | E | P0 | ✅ `portal/e2e/portal.spec.ts` |
| UI-02 | axe check on every screen | no violations | E | P0 | ✅ `portal/e2e/portal.spec.ts` |
| UI-03 | Unit tests for AuditLog, Overview, PolicyHistory, SmtpUsers, operator pages | — | U | P1 | ❌ |
| UI-04 | Portal against the real stack (`portal-e2e.sh`) | passes | E | P1 | ⚠️ not in CI (#20) |

## 6. Security (SEC)

| ID | Scenario | Expected | Lvl | Pri | Status |
|---|---|---|---|---|---|
| SEC-01 | Open relay: no AUTH, recipient outside `domains.inbound` on :25; no AUTH on :587 | `550` / `530` | I | P0 | ✅ `SmtpTenantSettingsIntegrationTest`, `SmtpAuthIntegrationTest` |
| SEC-02 | A tenant with **no** `domains.inbound` accepts every recipient on :25 | by design. **Risk:** a tenant that forgets the block is an open relay to its upstream. Consider requiring it for READY | I | P1 | ⚠️ documented by `noDomainsBlockAcceptsAnyRecipient` |
| SEC-03 | CR, LF, NUL and percent-encoded forms in MAIL/RCPT (CVE-2025-59419) | `501`, closed | U | P0 | ✅ `SmtpEnvelopeValidatorTest`, Jazzer `SmtpEnvelopeValidatorFuzzTest` with a 15-input seed corpus |
| SEC-04 | **SMTP smuggling**: `\n.\n`, `\n.\r\n`, `\r\n.\n`, `\r.\r\n`, `\r\n.\r` | one message upstream, no second MAIL | I | P0 | ✅ `SmtpSmugglingIntegrationTest` (🐞 #48, fixed) |
| SEC-05 | Header injection through `headerTag`, `rejectMessage`, notice subjects | refused or neutralised | U | P1 | ⚠️ notices covered (`QuarantineNotifierTest`); see POL-08 |
| SEC-06 | Tenant isolation: schema per tenant in the API and quarantine; a key or login for one tenant used on another | 403 / no data | I | P0 | ✅ `MultiTenancyIsolationTest` (both services), API-01 |
| SEC-07 | quarantine-service key: missing, wrong, near-miss, the old `dev-key` default | refused everywhere; no default (code and `application.yml`); constant-time compare | I | P0 | ✅ `QuarantineAuthIntegrationTest` (🐞 #52, fixed) |
| SEC-08 | One quarantine-service key covers every tenant, so a proxy can ingest into another tenant | design risk. Per-tenant keys are a follow-up | — | P1 | ❌ |
| SEC-09 | management-api `MANAGEMENT_API_KEY`: no default; the old `dev-key` refused | no default (code and `application.yml`), refuses to start without it, as in SEC-07 | U+I | P0 | ✅ `OperatorKeyDefaultTest`, `AuthorizationMatrixIntegrationTest` (🐞 #54, fixed) |
| SEC-10 | SMTP AUTH brute force | connection closed after 3 failures; address locked out (`421 4.7.0`) after 10 in 15 min, even with the right password | I | P1 | ✅ `SmtpAuthThrottleIntegrationTest`, `AuthThrottleTest` (#26) |
| SEC-11 | Webhook SSRF from the proxy: `169.254.169.254`, `127.0.0.1`, `[::1]`, private DNS, DNS rebinding | refused | U | P0 | ⚠️ test send only (`WebhookTesterTest`); proxy side 🐞 #43 |
| SEC-12 | Secrets (webhook secret, API keys, SMTP passwords) never in logs, `toString` or GET responses; keys and passwords stored hashed | as stated | U+I | P0 | ✅ `PolicyYamlLoaderTest`, `TenantApiKeyIntegrationTest`, `SmtpUserIntegrationTest` |
| SEC-13 | TLS floor on :25/:587 and to the relay: no TLS 1.0 or 1.1 | handshake refused | I | P1 | ❌ |
| SEC-14 | Dependency and image CVEs (OWASP dependency-check or Trivy on Maven/npm; Trivy on the 5 images) | no High/Critical without a waiver | CI | P1 | ❌ |
| SEC-15 | Containers: non-root, capabilities dropped (checked on the rendered chart) | as in [security.md](../security.md) | CI | P1 | ⚠️ `helm template` renders but nothing asserts it |

## 7. Resilience and performance (RES, PERF)

| ID | Scenario | Expected | Lvl | Pri | Status |
|---|---|---|---|---|---|
| RES-01 | Upstream relay refuses or is down | `451`, nothing recorded as delivered, session reusable | I | P0 | ✅ `SmtpSessionResilienceIntegrationTest` |
| RES-02 | Scan pipeline crashes (an engine throws) | `451`, session reusable | I | P0 | ✅ `SmtpSessionResilienceIntegrationTest` |
| RES-03 | ClamAV / Presidio / Tika down or hanging | see SCAN-01/02 | I | P0 | ✅ `ScanFailModeIntegrationTest` |
| RES-04 | quarantine-service down when a message is held | `451`, the sender retries, nothing lost | I | P0 | ⚠️ `HttpQuarantineStoreTest` (client); add end to end |
| RES-05 | management-api down: policy refresh and user refresh | last good policy and users kept | U | P0 | ✅ `SmtpUserRefreshServiceTest`, POL-04 |
| RES-06 | Postgres or S3 down for quarantine-service | ingest `5xx` → proxy `451`; release `5xx`, stays HELD | I | P1 | ❌ |
| RES-07 | Upstream slow (read timeout) or RST mid-DATA | `451` within the timeout | I | P1 | ❌ |
| RES-08 | Proxy pod restarts mid-transaction | client sees a reset or `421`, retries; no duplicate | E | P1 | ❌ |
| RES-09 | Policy hot-reload under load | every message is evaluated against one complete policy | I | P2 | ❌ |
| PERF-01 | Baseline: N concurrent senders × 100 KB and 10 MB, engines stubbed and real | record throughput, p50/p95 time from DATA to 250, heap | P | P1 | ❌ harness to build |
| PERF-02 | Soak: 2 h at a steady rate | flat heap; no leaked temp files, file descriptors or virtual threads | P | P2 | ❌ |
| PERF-03 | Limits: 1,000 recipients; 1,000 connections; 20 × 25 MB in parallel against the pod limit | no OOM; a documented ceiling (no connection limit today) | P | P1 | ❌ |

## 8. Deployment smoke (DEP)

| ID | Scenario | Lvl | Pri | Status |
|---|---|---|---|---|
| DEP-01 | `helm lint` and `helm template` for both charts | CI | P0 | ✅ CI job `helm` |
| DEP-02 | kind E2E: EICAR → 550, PII held, cross-tenant quarantine refused, release / 409 / delete, injection → 501, metrics | E | P0 | ⚠️ `deploy/kind/e2e-test.sh` not run since 9c (#20) |
| DEP-03 | kind: 9d quarantine pass-through and 9e endpoints | E | P1 | ❌ #20 |
| DEP-04 | Provisioner image built and run against kind | E | P1 | ❌ #23 |
| DEP-05 | Lean host checklist: deploy, a message in and out on 25/587, quarantine and release, portal login, upgrade, then roll back | M | P0 | ❌ #24 |

## 9. Traceability

| Item | Test IDs |
|---|---|
| #48 SMTP smuggling via bare-LF end of DATA (fixed) | SEC-04 |
| #49 8-bit body corrupted by UTF-8 decoding (fixed) | SMTP-10 |
| #50 session stuck after a 451 (fixed) | SMTP-16, RES-01, RES-02 |
| #51 concurrent quarantine release delivers twice (fixed) | Q-03, Q-04 |
| #52 quarantine-service `dev-key` default (fixed) | SEC-07 |
| #53 scanner outage fails open without a `SUSPICIOUS_CONTENT` rule (fixed: deferred with 451) | SCAN-01, SCAN-02 |
| #54 management-api `dev-key` default (fixed) | SEC-09 |
| #55 quarantine API 500 for an unprovisioned tenant | Q-11 |
| #43 webhook SSRF, bulk rate limit | SEC-11, Q-09 |
| #26 AUTH throttling, If-Match on more writes | SEC-10, API-04 |
| #44 audit-write gaps | API-07 |
| #45 webhook override, quarantine contract | API-08, API-09 |
| #20 kind E2E coverage and CI | DEP-02, DEP-03, UI-04 |
| #23 provisioner image | DEP-04 |
| #24 AWS (lean / EKS) verification | DEP-05 |

## Coverage

`mvn verify` writes a JaCoCo report per module to `<module>/target/site/jacoco/index.html`; CI uploads them as the `coverage` artifact. There is no gate yet.

Line coverage on 2026-12-05:

| Module | Coverage |
|---|---|
| common | 33% |
| scan-pipeline | 73% |
| policy-engine | 77% |
| smtp-proxy | 66% |
| management-api | 91% |
| quarantine-service | 89% |
| ai-gateway | new in 10a |

Reports are per module. So `common`'s figure is low: its relay client is tested from `smtp-proxy`. Once the P1 gaps above are closed, set a per-module floor at the then-current line coverage, so coverage can't fall.

## Next to automate (P1, in order)
1. SMTP-18 and SMTP-17: PIPELINING around the end of DATA.
2. POL-08 and SEC-05: validate `rejectCode`, `rejectMessage` and `headerTag` on PUT.
3. SEC-14: a Trivy job (filesystem and images), not blocking at first.
4. PERF-01: a load harness (a JUnit `@Tag("perf")` class driving `RawSmtpClient` against `TestProxy`, excluded from `mvn verify`), then the same against kind.
5. DEP-02 / UI-04: run the kind E2E and `portal-e2e.sh` in a nightly CI job.
6. SCAN-04 / SCAN-05: archives in ClamAV; decoded-text PII.
