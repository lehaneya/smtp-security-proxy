# Roadmap and open work

**Last updated:** 2026-12-11 (Phase 10 done except 10f, the Gemini eval and the EKS manifest: sender history for BEC, #96; operator AI-plan form, #98; AI integration tests and Anthropic golden-set eval with redaction, #19; 10e done: AI budgets, metering, metrics, portal AI form and usage card; operator AI-plan form split out, #98; 10d done: sender notices; 10c done: outbound context, term/phrase and trusted Authentication-Results pre-checks, golden set for every category; 10g done: BEC detection wired end to end, with the 10c `common` / `AiScanEngine` / fail-mode plumbing, #69; sender-relationship history split out, #96; quarantine API omits the arrival TLS fields, #97; 10a and 10b done: ai-gateway, PII redaction, token cap, provider retention checklist, #13, #14; 11a spike started, #56; relay client certificate and `Received:` header pulled forward, #58, #59; reordered by priority for the M365-front-door, MSP-pilot plan; new Pilot readiness items #89–#92; built-in blocklist misses `.ps1`, Mach-O and `.class`, #67; bug list ordered by priority; SMTP AUTH throttling, #26; scanner outage fails closed, #53; Phase 12b: NIST hybrid groups for Microsoft 365, #87; Phase 12g planned: customer PQC readiness, #84–#86; Phase 12 planned: post-quantum TLS readiness, #72–#81; Phase 11 planned: Microsoft 365 and Google Workspace, #56–#64; QA test plan: [guides/test-plan.md](guides/test-plan.md); bugs #48–#55, #65–#66)

Phases 1–9 are finished; their notes are in [history/phases.md](history/phases.md). This file is ordered by priority (see below). Library versions and key decisions are in [architecture.md](architecture.md).

## Priorities

The product sits **in front of Microsoft 365 or Google Workspace** (Phase 11) and leaves spam filtering to Microsoft or Google, whose Enhanced Filtering keeps working behind us. It sells three things the provider doesn't do well for a small regulated firm: **outbound DLP** (Canadian PII), **AI detection of business email compromise and payment fraud**, and **TLS / post-quantum compliance reports**. The first customers are regulated Ontario SMBs (accounting, law), sold through MSPs, starting with paid pilots. Ontario is the starting market, not the only one: the same features sell in the US, and hosting stays on AWS so a US region can be added later.

Every section below carries a priority. Nothing was removed; sections were reordered and annotated.

| Priority | What | Why |
|---|---|---|
| **1** | [Phase 11](#phase-11--microsoft-365-and-google-workspace-integration--planned--priority-1): Microsoft 365 / Google Workspace integration (11a–11g) | Without it no firm on M365 can be onboarded, and that is nearly every target customer. Microsoft 365 before Google Workspace. |
| **2** | [Pilot readiness](#pilot-readiness--what-a-paid-msp-pilot-needs--priority-2): production deployment and hardening, ops and on-call, Canadian PII DLP, observe mode, the PQC readiness report (12g), Canadian data residency on AWS | What an MSP needs before it puts a paying client's mail through us. Includes the open bugs, verification gaps and lean deploy wiring from [Bugs and Verification](#bugs-and-verification--priority-2). |
| **3** | [Phase 10](#phase-10--ai-content-inspection-llm--planned--priority-3): AI inspection, BEC detection (10g) first | The upsell. BEC is the strongest AI story, but a pilot can start on DLP and compliance without it. |
| **4** | Everything else: feature follow-ups, EKS-only wiring, 11h, the rest of Phase 12 (12b–12f, #86) | Useful, but no pilot or sale waits on it. |

Within a priority, work top to bottom. When a priority changes, move the section and update this table and the GitHub project together.

## Phase 11 — Microsoft 365 and Google Workspace Integration ⏳ PLANNED · Priority 1

> **Priority 1.** The product only sells as a complement to Microsoft 365 (and Google Workspace), so this is the first thing to build, before any AI feature. Do the Microsoft 365 flows first: most Ontario accounting and law firms run on it; the Google flows follow. For the first pilot, one tenant on one host might skip the shared front door (11b), since that tenant can own :25; confirm in 11a whether 11c can tell connector traffic apart without XCLIENT. 11h stays low priority (Priority 4).

Goal: let customers whose mail runs on Exchange Online (Microsoft 365) or Gmail (Google Workspace) put the proxy in front of it the way they would any secure email gateway, in both directions:
- **Inbound:** internet → MX (our :25) → scan → hand-off to Exchange Online or Gmail.
- **Outbound:** Exchange Online outbound connector, or a Gmail routing rule → our :25 → scan → **back to the provider ("hairpin")**, which delivers to the internet. The customer's SPF, DKIM signing and IP reputation stay with Microsoft or Google; we never send to the internet ourselves.

What is missing today:
- **Direction comes only from the port.** Both providers deliver to **:25 with STARTTLS and no SMTP AUTH**, but our outbound listener is :587 with AUTH.
- **One tenant per :25.** Lean binds host :25 once. The shared NLB routes by port, which MX records and M365 connectors can't use.
- **No check of who is connecting.** Every M365 or Google customer shares the providers' sending IPs. A connection must be tied to one tenant by more than its IP, or the proxy becomes an open relay for every M365 or Google tenant.
- **Relay client:** it has no client certificate (M365 ties a connector to a tenant by certificate), adds no `Received:` header (skip listing needs the original IP), does no ARC sealing and has no loop protection.

Flows:
| Flow | Path | Provider side |
|---|---|---|
| Inbound, M365 | MX → front door :25 (by RCPT domain) → tenant proxy → `<tenant>.mail.protection.outlook.com`, TLS required + client cert | Partner inbound connector restricted to our certificate; Enhanced Filtering (skip listing) on our IPs; us as a trusted ARC sealer |
| Inbound, Google | MX → front door → tenant proxy → `aspmx.l.google.com`, TLS required | Inbound gateway with our IPs, "reject mail not from gateway IPs", "require TLS", header regexp `^X-SmtpProxy-Spam:` treated as spam |
| Outbound, M365 | EXO outbound connector (smart host = front door, TLS + SAN check) → tenant proxy checks `X-MS-Exchange-CrossTenant-Id` → scan → EXO via an on-premises inbound connector tied to our per-tenant certificate → internet | Outbound connector, inbound connector, transport rule that routes internal senders to us except mail from our egress IPs (loop break) |
| Outbound, Google | Gmail routing rule (change route, add the per-tenant secret header) → tenant proxy checks the secret → scan → `smtp-relay.gmail.com` → internet | Routing rule, SMTP relay service entry for our egress IPs (TLS required, only addresses in my domains) |

Onboarding: the portal gets one tab per platform. **Microsoft 365:** a read-only Microsoft sign-in fills in the tenant ID and domains, then the portal generates a script that the admin pastes into Azure Cloud Shell. **Google Workspace:** a step-by-step wizard, because Google has no API for these settings. Both tabs end in a live verifier. We never hold admin rights in a customer's tenant.

### 11a — Spike: prove both hairpin flows on test tenants 🔄 IN PROGRESS — #56
Runbook, pre-reading and results table: [guides/spike-11a.md](guides/spike-11a.md).
- [ ] M365 tenant (the Developer Program sandbox is no longer given to everyone; a Business Basic trial is the fallback) and a Google Workspace trial. Run all four flows end to end with a hand-configured proxy.
- [ ] Decide the per-tenant certificate name: our subdomain `<id>.connect.<our-domain>`, or a subdomain the customer delegates with a CNAME for ACME DNS-01. MC1226222 requires a unique certificate per tenant, so a shared wildcard is not enough. It also says the certificate domain must be an accepted domain of the customer's tenant (otherwise relay fails with `5.7.64 TenantAttribution`), which rules out our own subdomain. The spike confirms that a subdomain of an accepted domain is enough.
- [x] Prerequisites pulled forward for the spike: the relay presents a client certificate when asked (`SMTP_RELAY_CLIENT_CERT_PATH` / `_KEY_PATH`, `QUARANTINE_RELAY_CLIENT_*`, Helm `smtp.relay.clientCertSecretName`), and every accepted message gets our `Received:` header. The M365 outbound flow runs first with an IP-based connector (smoke test), then with the certificate.
- [ ] Google warns that relaying Gmail-originated mail back through `smtp-relay.gmail.com` gets only "best effort" support (loops, quota). The spike shows whether the Google hairpin is reliable enough, or needs another design.
- [ ] Decide the outbound loop break. M365: a transport-rule exception for our egress IPs. Google: a routing-rule exception (egress IP or a rotating token header). Confirm an internal user can't forge a bypass of the scan.
- [ ] Record the decisions in [architecture.md](architecture.md) Key Decisions, along with where the provider IP ranges come from (the Microsoft 365 endpoints web service, Google's `_spf.google.com` netblocks).

### 11b — Shared SMTP front door on :25 (`smtp-router`) — #57
- [ ] New module `smtp-router` (Netty, reusing smtp-proxy's line codec and STARTTLS handling). It handles EHLO, STARTTLS, MAIL and RCPT itself, picks the tenant, opens a session to that tenant's proxy pod and replays the envelope.
- [ ] Routing:
  - Connections from M365 or Google IP ranges (refreshed on a schedule) route by **MAIL FROM** domain.
  - All other connections route by **RCPT TO** domain.
  - In a transaction whose recipients belong to more than one tenant, recipients for any tenant other than the first get `452 4.5.3`, and the sender retries them in a separate transaction.
  - Unknown domains get `550 5.1.2`.
- [ ] Client IP, HELO name and TLS details are passed to the proxy with **XCLIENT**. smtp-proxy accepts XCLIENT only from the router (pod CIDR allowlist or mTLS).
- [ ] **Domain registry** in management-api:
  - A domain belongs to at most one tenant.
  - It routes only after a DNS TXT token proves ownership.
  - The router reads the map with its own scoped key, using ETag polling like `PolicyRefreshService`.
- [ ] Deploy wiring:
  - lean: the router binds host :25 through ServiceLB, and tenant Services become ClusterIP;
  - EKS: the shared NLB's :25 listener goes to the router;
  - kind: added to the e2e.

  Update the :25 limits in [deploy-lean.md](guides/deploy-lean.md) and [deploy-eks.md](guides/deploy-eks.md). Add the router to [costing.md](costing.md).
- [ ] Per-source connection and rate limits in the router.

### 11c — Connector-sourced outbound in smtp-proxy — #58
- [ ] New session origin `CONNECTOR`: set when XCLIENT reports a source in the M365 or Google ranges. Direction is OUTBOUND on :25, STARTTLS is required and there is no AUTH.
- [ ] Tenant attribution, checked after DATA. A mismatch gets `550 5.7.1`.
  - M365: `X-MS-Exchange-CrossTenant-Id` equals `platform.m365.tenantId`.
  - Google: `X-SmtpProxy-Tenant-Auth` equals the tenant's secret (constant-time compare). The header is removed before relay.
  - Both: the sender domain is in `domains.outbound`.
- [x] A `Received:` header on every accepted message (pulled forward for 11a).
- [ ] Loop detection: reject when our own hop already appears more than N times.
- [ ] Policy section `platform`, validated on PUT:
  - `type: MICROSOFT_365 | GOOGLE_WORKSPACE | GENERIC`, `m365.tenantId`, `m365.smartHost`, `google.relayHost`;
  - it fills in the `relay` / `outboundRelay` defaults, with TLS `REQUIRED`.

  The Google secret is stored in the tenant schema and reaches the proxy through the credentials endpoint, like SMTP users. It never appears in the policy. It can be rotated.
- [ ] Reference docs: [policy.md](reference/policy.md), [configuration.md](reference/configuration.md), [management-api.md](reference/management-api.md).

### 11d — Relay client for provider hand-off — #59
- [x] Relay presents a client certificate from a mounted Secret (env or Helm `smtp.relay.clientCertSecretName`); quarantine release can present the same one (`QUARANTINE_RELAY_CLIENT_*`). Pulled forward for 11a.
- [ ] One certificate per tenant issued by cert-manager (name from the 11a decision), wired by the provisioner. It serves both the inbound partner connector and the outbound hairpin connector.
- [ ] Quarantine release uses the same relay path and certificate in the deployed stack, so released mail reaches Exchange Online or Gmail.
- [ ] Scan verdict as provider-readable headers: `X-SmtpProxy-Spam: yes` for the Gmail header regexp. For M365, the documented transport rule sets SCL from the same header.

### 11e — ARC sealing (trusted sealer for inbound) — #60
- [ ] `ARC-Seal`, `ARC-Message-Signature` and `ARC-Authentication-Results` on inbound relay, recording the SPF / DKIM / DMARC results the proxy saw. This is shared work with the 10c pre-checks.
- [ ] Platform signing key per environment, kept in a Secret and published at `<selector>._domainkey.<arc-domain>`. Rotation is documented.
- [ ] M365 customers add our ARC domain as a trusted sealer (`Set-ArcConfig`). Gmail evaluates ARC without any setting.

### 11f — Portal onboarding (one tab per platform) and verifier — #61
- [ ] A "Mail platform" page with a **Microsoft 365** tab and a **Google Workspace** tab. Choosing a tab sets `platform.type`.
- [ ] **Microsoft 365 tab:**
  - "Sign in with Microsoft" uses a multi-tenant Entra app with delegated, read-only scopes (`openid`, `Domain.Read.All`). No token is stored.
  - The sign-in fills `m365.tenantId` from the `tid` claim and offers the tenant's verified domains for `domains.*`.
  - The portal then generates a tenant-specific script for Azure Cloud Shell (`Connect-ExchangeOnline`). The script creates the connectors with our certificate name, Enhanced Filtering, `Set-ArcConfig` and the loop-break transport rule.
  - The admin runs the script under their own login.
- [ ] **Google Workspace tab:** a step-by-step wizard covering the inbound gateway, the routing rule with the secret header (shown once, can be rotated) and the SMTP relay service entry.
- [ ] Both tabs: verify domains (TXT) → show the MX and front-door host → run the checks.
- [ ] Verifier endpoint `/api/v1/customers/{id}/platform/checks`. It checks that:
  - MX points at us and SPF is valid;
  - the provider endpoint resolves and negotiates TLS;
  - a test message makes the round trip in each direction, tracked by a token header;
  - the returned `Authentication-Results` show ARC is trusted.
- [ ] Onboarding state on the Overview page. Regenerate the portal API client.

### 11g — Customer guides — #62
- [ ] New `guides/microsoft-365.md` and `guides/google-workspace.md`: setup, cut-over order (connectors before MX), rollback, and troubleshooting (`5.7.64 TenantAttribution`, `5.7.51`, Gmail gateway TLS rejects). Link both from [README.md](README.md).

### 11h — Later (low priority): one-shot automatic apply for M365 — #63 (Priority 4)
- [ ] The admin signs in with delegated `Exchange.Manage`. A small `pwsh` runner (ExchangeOnlineManagement module) applies the 11f script once with that short-lived token. No refresh token is kept, and every cmdlet is recorded in the 9e audit log. Needs its own security review; build it only if customers ask for it.
- Out of scope: standing app-only access (`Exchange.ManageAsApp` plus an Exchange role in each customer tenant). A breach of our service would then control every customer's mail flow.

### Verification — #64
- [ ] Unit tests:
  - router: MAIL FROM vs RCPT routing, mixed-tenant RCPT, unknown domain;
  - XCLIENT from an untrusted peer is refused;
  - attribution mismatch is rejected;
  - loop detection;
  - ARC signatures pass a reference verifier.
- [ ] Integration (Testcontainers): router plus two tenant proxies sharing one :25, inbound to each. A fake connector source with a right and a wrong CrossTenant-Id or secret.
- [ ] kind e2e: the front door on :25 routes two tenants.
- [ ] Live, by hand, results recorded in the issue: both platforms, both directions, on the 11a test tenants. The verifier is green on each.


## Pilot readiness — what a paid MSP pilot needs · Priority 2

Goal: one Ontario firm, onboarded by an MSP, running a 90-day paid pilot on real mail without risk to its mail flow. This section adds the items that weren't on the roadmap and points at the existing ones that a pilot needs.

### P2a — Production deployment and hardening (existing items)
- [ ] Open bugs and security gaps in [Bugs and Verification](#bugs-and-verification--priority-2): #44, #55.
- [ ] Run on a real host end to end: #24 (lean first; pilots run on one lean-style host), provisioner image #23, kind e2e coverage #20.
- [ ] Lean deploy wiring: primary tenant via the provisioning API, OIDC env — #21. EKS-only wiring (#22) can wait (Priority 4) unless a pilot needs EKS.

### P2b — Ops and on-call basics — #91
- [ ] Alerts that reach a phone: proxy down, deferrals (`smtp_messages_deferred_total`), scanner failures, certificate expiry, disk, failed `postgres-backup` job. Metrics exist ([metrics.md](reference/metrics.md)); no alert rules do.
- [ ] External uptime check of the :25 banner and the portal.
- [ ] Runbooks: mail deferred or stuck, scanner down (fail-closed 451), certificate renewal, restore, and a tested **break-glass** that routes mail straight back to Microsoft 365 within minutes.
- [ ] Timed restore drill: Postgres dump and quarantine objects onto a fresh host.
- [ ] Incident and PIPEDA breach-notification procedure; response times written into the pilot agreement.

### P2c — Outbound DLP with Canadian PII — #89
- [ ] Presidio custom recognizers (none ship for Canada):
  - `CA_SIN`: 9 digits, Luhn check, context words;
  - `CA_OHIP`: 10 digits plus an optional 2-letter version code, context words;
  - `CA_BANK_ACCOUNT`: transit (5) + institution (3) + account number, in cheque / MICR and EFT formats.
- [ ] Default outbound DLP policy pack for accounting and law firms.
- [ ] Labelled test set with look-alike false positives (phone, invoice and order numbers). Update [policy.md](reference/policy.md).

### P2d — Observe (tag-only) mode — #90
- [ ] Tenant-wide switch that turns every `REJECT` / `QUARANTINE` into `TAG_AND_FORWARD` and records what would have happened, so a pilot starts without holding a client's real mail.
- [ ] "Would have blocked" counts by rule and category for the pilot's success report.
- [ ] Decide how scanner outages behave in observe mode (today they defer with 451, #53).

### P2e — PQC / TLS readiness report (12g)
- [ ] The compliance deliverable: readiness report in the portal and API with CSV export — #84; measure the port-25 edges — #85. Details stay in [12g](#12g--customer-pqc-readiness-p1--priority-2). Per-partner enforcement (#86) is Priority 4.

### P2f — Hosting: stay on AWS `ca-central-1` (decided 2026-12-08) — #92
- [x] **Decided: stay on AWS in `ca-central-1` (Montreal).** It keeps customer mail and data in Canada, which is what Ontario firms and their regulators ask for, and it makes a US region easy to add later. AWS is US-owned (US CLOUD Act), so the pitch is **"your data stays in Canada"**, never "Canadian-owned".
- [ ] Ask about ownership in the MSP interviews. Revisit a Canadian-owned host (candidates: ThinkOn, Aptum; needs :25 both ways, a k3s-capable VM, S3-compatible storage, and porting the AWS-specific lean scripts) only if several MSPs say Canadian ownership decides the sale.
- [ ] Deploy Canadian tenants with `AWS_REGION=ca-central-1` (the lean default is `us-east-1`) and verify `lean-up.sh` end to end there, with #24. Update [costing.md](costing.md) for Montreal prices.
- [ ] Keep the region a setting, never hard-coded, so a separate US deployment can be added for US customers without a rebuild. Ontario is the starting market, not the only one.
- [ ] The pilot agreement names the region where mail and quarantine objects are stored.

## Bugs and Verification · Priority 2

> **Priority 2** (pilot readiness), except **Feature follow-ups** (Priority 4) and EKS-only deploy lines (#22, Priority 4).

Every "not done / not verified" item from the phase notes in [history/phases.md](history/phases.md), in one list, each linked to the GitHub backlog (project **@SMTP-Proxy**). Tick an item here and in its issue when it is done. The phase notes there are kept unchanged for history.

### Known bugs and security gaps (Priority 2)
Ordered by priority: what an anonymous sender can exploit comes first, then what needs a tenant login, then integrity and correctness.
1. [x] Proxy's live webhook delivery has no private-address (SSRF) guard; the 9c test send does. A tenant admin can make the proxy POST to in-cluster services. Fixed: shared `WebhookAddressGuard`, plus a webhook egress rule in the smtp-proxy NetworkPolicy. (9c) — #43
2. [x] Webhook test send: address check and connection resolve DNS separately (rebinding); no egress NetworkPolicy yet. Fixed: the check runs in the client's DNS resolver on the addresses it connects to, for the test send and live alerts. (9c) — #43
3. [ ] A failed audit write for a quarantine action is only logged; the action already happened upstream. (9e) — #44
4. [ ] API key issue is audited after the key is stored, not in one transaction. (9e) — #44
5. [x] No rate limit on bulk quarantine release/delete, in management-api or quarantine-service. Fixed: per-tenant limit in quarantine-service (`QUARANTINE_BULK_MAX_PER_MINUTE`, 429 + `Retry-After`, passed through by management-api). (9d) — #43
6. [ ] quarantine API answers 500 (SQL error) for a tenant that was never provisioned, not 404. (QA Q-11) — #55
7. [ ] Quarantine list and get never return the arrival TLS fields (`tlsProtocol`, `tlsCipherSuite`, `tlsNamedGroup`, `tlsKexClass`) that the docs and the OpenAPI document promise: they are stored on ingest but `QuarantineMessageView` lacks them. (12c) — #97

### Verification not yet done (Priority 2)
- [ ] Nothing from 8a onward has run on a real lean host or EKS (AWS verification deferred). (9b–9e) — #24
- [ ] The provisioner image has never been built; not smoke-tested against kind. (9b) — #23
- [x] `deploy/kind/e2e-test.sh` only syntax-checked after the 9c paging change; never run. Now passes, run with `portal-e2e.sh` by `deploy/kind/run-all.sh`. (9c) — #20 (rest still open)
- [ ] kind e2e doesn't cover the 9d quarantine pass-through or the 9e endpoints. (9d, 9e) — #20
- [ ] kind has no automated-provisioning wiring. (9b) — #20
- [ ] Webhook tests cover only the customer-level `webhook.url`, not per-rule `webhookUrl` overrides. (9c) — #45
- [ ] `QuarantineApiDocs` mirrors quarantine-service's records by hand; no cross-module contract check. (9d) — #45
- [ ] Portal never run on a real lean host, with a Cognito pool, or on CloudFront (`portal-up/-deploy/-down` untested). (9f) — #24
- [ ] `deploy/kind/portal-e2e.sh` (portal against the real stack) isn't in CI. (9f) — #20

### Deploy wiring still missing (Priority 2 for lean; EKS-only lines Priority 4)
- [ ] `PORTAL_OIDC_*` env wired for lean and kind, but not for EKS (no manifests there). (9a, 9f) — #22
- [ ] `PORTAL_CORS_ALLOWED_ORIGINS` must be set by hand for CloudFront hosting (lean is same-origin). (9c, 9f) — #22, #11
- [ ] The lean primary tenant is still installed by `deploy.sh`, not through the provisioning API. (9b) — #21
- [ ] No IAM/ELB cleanup for tenants created by the old `bootstrap-aws.sh tenant-up`. (9b) — #22
- [ ] EKS has no management-api / quarantine-service manifests in the repo; env is only documented. (8d) — #22

### Feature follow-ups (Priority 4)
- [ ] API keys: `last_used_at` and expiry dates. (8b) — #26
- [ ] Webhook retries; batching or a digest for bursts of quarantine notices. (8c) — #26
- [ ] Bind authenticated SMTP users to allowed sender addresses. (8d) — #26
- [ ] Apply `domains.inbound` to the quarantine release path. (8d) — #26
- [ ] `If-Match` on customer and SMTP-user writes. (8e) — #26
- [ ] `/admin/v1/deployments` is still an unpaged array; `/admin/v1/tenants` (9e) is the paged view. (9c) — #26
- [ ] `/admin/v1/tenants/{id}` (storage only) is unchanged next to the deployment API. (9b) — #26
- [ ] Audit log has no retention, pruning or export. (9e) — #44
- [ ] Portal main bundle is 1.3 MB; split per route. (9f) — #26
- [ ] Proxies that read only the ConfigMap stay `NEVER_POLLED`; their applied version is only on the `smtp_policy_version` gauge. (9e) — #44

### Resolved
- [x] The built-in attachment blocklist never blocked PowerShell: Tika 3.1 has no `application/x-powershell` type, so `.ps1` was detected as `application/octet-stream`. `scan-pipeline/src/main/resources/custom-mimetypes.xml` now registers it (`.ps1`, `.psm1`, `.psd1`), and also ties `application/x-mach-binary` to Tika's Mach-O types and `application/x-java-applet` to `application/java-vm` (`.class`), which had the same gap. — #67
- [x] A scanner outage failed open unless the policy had a `SUSPICIOUS_CONTENT` rule, so a sender who could make an engine error or time out got mail through unscanned. Engine failures are now a separate `EngineFailed` result that matches no rule; unless another finding already rejects or quarantines the message, it is deferred with `451 4.7.0` and never relayed (`smtp_messages_deferred_total{reason="scan_failed"}`). (QA SCAN-01/02) — #53
- [x] No SMTP AUTH failure throttling or lockout; bcrypt cost was the only brake, and every attempt started an unbounded bcrypt thread. Now: per-address lockout (10 failures / 15 min, IPv6 per /64), the connection is closed after 3 failures, bcrypt checks are capped at 2 × CPUs, `smtp_auth_attempts_total` counts results, and the chart keeps client addresses (`externalTrafficPolicy: Local`). (8d) — #26
- [x] SMTP smuggling: a bare-LF `.` line ended DATA; only CRLF . CRLF does now (QA SEC-04). — #48
- [x] 8BITMIME bodies were decoded as UTF-8 and corrupted; DATA stays bytes end to end (QA SMTP-10). — #49
- [x] The SMTP session stayed stuck (503) after a 451 at end of DATA (QA SMTP-16). — #50
- [x] Concurrent quarantine releases delivered a message more than once; release now claims it first (QA Q-03). — #51
- [x] management-api's operator key `MANAGEMENT_API_KEY` defaulted to `dev-key`; it now has no default and the service refuses to start without it (QA SEC-09). — #54
- [x] quarantine-service's API key defaulted to `dev-key` and was compared non-constant-time (QA SEC-07). The first fix left the default in `application.yml`; that is gone too, so the service really refuses to start without a key. — #52
- [x] The portal crashed (`reading 'size'`) when the Quarantine status filter left Held: Fluent's DataGrid fixes controlled selection on mount; the grid now remounts when selection turns on or off. — #65
- [x] Relay `OPPORTUNISTIC` TLS mode trusted any certificate; it now verifies chain and host name once TLS is up, with a lab-only `allowUnverifiedTls` escape hatch. (12, PQC-0a) — #72
- [x] Relays configured by env were always plaintext; `SMTP_RELAY_TLS_MODE` / `SMTP_OUTBOUND_RELAY_TLS_MODE` and the `QUARANTINE_*` equivalents now default to `OPPORTUNISTIC`. (12, PQC-0b) — #73
- [x] `SMTP_TLS_SELF_SIGNED` (default `true`) won over `SMTP_TLS_CERT_PATH`, so a deployment with real cert paths but no flag served a self-signed cert; configured paths now win. (12, PQC-0d) — #75
- [x] dev-setup lost quarantined `.eml` objects on every restart (LocalStack's free edition ignores `PERSISTENCE`), so those messages failed to release with `could not stage the message`; dev-setup now uses `adobe/s3mock` on a named volume. — #66
- [x] shellcheck now also runs locally (docker image); deploy scripts clean (9f).
- [x] `actor` on non-policy changes (8e): every tenant change is in the 9e audit log.
- [x] Quarantine releases/deletes were only logged, not stored (9d): recorded in the 9e audit log.
- [x] Quarantined messages had no subject (the proxy sent `subject: null`): quarantine-service now reads it from the stored message's headers at ingest, so the portal list and `q` search work. Rows stored before this stay blank.
- [x] MinIO's public images are gone (Docker Hub, quay.io): `deploy/kind` uses LocalStack S3 (`localstack/localstack:3.4`, `11-s3.yaml`; recreated per run, so no persistence needed); `dev-setup/` uses `adobe/s3mock` (#66).
- [x] Local manual testing: `dev-setup/` runs the whole stack in Docker Compose (`dev.sh up`, `samples`), with `stop-local-stacks.sh` and start guards for switching with `deploy/local` (same ports).

## Phase 10 — AI Content Inspection (LLM) ⏳ PLANNED · Priority 3

> **Priority 3: the upsell.** 10a–10e and 10g are done, with the sender history (#96), the operator AI-plan form (#98), the integration tests and the Anthropic golden-set eval (#19). Open: the Gemini eval (#19), the gateway's EKS manifest (with #22), and 10f.

Goal: pass message text through a lightweight hosted LLM to catch what pattern engines miss.
- **Outbound:** AI-era data leaks (source code, financial data, proprietary terms pasted in by AI writing tools and plugins) and brand guardrails: tone, robotic or off-brand wording, unapproved pricing promises, and claims that contradict the tenant's own facts ("hallucinations").
- **Inbound:** business email compromise (BEC): executive or vendor impersonation, invoice and bank-detail fraud, gift-card and payroll requests. Also hyper-personalised spear phishing and social-engineering patterns (urgency, authority, secrecy).
- **Outbound BEC:** a compromised internal mailbox sending bank-detail changes or urgent payment requests to customers.

Hosted models (Gemini, Claude) come first. The provider must be swappable by configuration, and customers with privacy concerns can later upgrade to a self-hosted model (10f). The check runs **inline** as another scan engine, so the existing REJECT / QUARANTINE / TAG / webhook actions all apply unchanged.

**Build order: BEC detection (10g) is the highest-priority AI feature and ships first.** Order: 10a gateway → 10b minimisation → **10g BEC**, which brings only the 10c plumbing it needs (`AiFinding` / `Unscanned`, `AI_FINDING`, `AiScanEngine`, `scanning.ai` with inbound checks, failure modes) → the remaining 10c categories (outbound leaks, brand, pricing) → 10d → 10e → 10f. The 10a golden-set eval starts with the BEC samples.

### 10a — Provider abstraction + shared `ai-gateway` service — #13
- [x] New module `ai-gateway/`: a small shared service, like Presidio, called by proxies over internal K8s DNS with their tenant key (checked with management-api's new `GET …/customers/{id}/key-check`, cached 60 s). It is the **only** component that holds LLM provider keys, so they never land in per-tenant namespaces. See [reference/ai-gateway.md](reference/ai-gateway.md).
- [x] SPI `LlmProvider { String name(); CompletableFuture<LlmVerdict> inspect(LlmInspectRequest) }`. Adapters use the JDK `HttpClient` (no vendor SDKs, like the Presidio client):
  - `GeminiProvider`: JSON output via `responseSchema`.
  - `AnthropicProvider`: JSON output via structured outputs (`output_config.format`); forced tool use, the original plan, is rejected by current Claude models.
  - `OpenAiCompatibleProvider`: OpenAI, and later vLLM / Ollama for self-hosted models (10f).
- [x] The prompt and the output JSON Schema are **provider-neutral**; each adapter only maps them to its native structured-output feature. Output is validated with Jackson; invalid output counts as an error and triggers the tenant's failure mode.
- [x] Routing: operator env sets the default provider and model (`AI_PROVIDER`, `AI_MODEL`; default `anthropic` / `claude-sonnet-5-5`; Haiku 5.5 failed the golden set on precision, see [ai-gateway](reference/ai-gateway.md#providers)). An operator-only per-tenant override file (`AI_TENANT_OVERRIDES_FILE`) selects a different provider or endpoint (the hook for 10f).
- [x] Prompt layout for caching: the fixed system prompt and the tenant's `ai` context come first, the message last, so Anthropic prompt caching / Gemini context caching cut cost.
- [x] Golden-set eval harness: labelled sample emails for every category, run against each provider and model. A provider or model swap must meet the same precision/recall thresholds before it becomes the default. Starts with the BEC samples (`mvn -pl ai-gateway -am verify -Peval`); the other categories' samples come with 10c.
- [ ] EKS manifest for the gateway, with the EKS platform manifests (#22).

### 10b — Data minimisation (in the gateway, so an older proxy can't bypass it) ✅ — #14
- [x] Text only: mime4j extracts subject, plain-text body (HTML stripped) and selected headers. **Attachments are never sent**; they stay with ClamAV / Tika. Built with the 10a gateway API, which takes the raw message.
- [x] PII redacted before the call using the Presidio analyzer's spans, replaced with typed placeholders (`<CREDIT_CARD>`, `<IBAN_CODE>`; an address keeps its domain, `<EMAIL_ADDRESS>@gmail.com`). Subject and body only; names, URLs and address headers stay for the impersonation checks. Presidio down → `503 REDACTION_UNAVAILABLE`, never unredacted text. Raw PII leaks are still caught by the existing `PII_DETECTED` rules.
- [x] Input truncated to `AI_MAX_INPUT_TOKENS` (operator cap, default 8,000 estimated tokens for headers + body; a request's `maxInputTokens` can only tighten it, as in 8c). The policy field that sets it arrives with `scanning.ai` in 10c.
- [x] Only providers / plans with zero data retention and no training on inputs; the settings for each provider are documented ([operator checklist](reference/ai-gateway.md#data-retention-and-training-operator-checklist)); the OpenAI adapter sends `store: false`. Prompts and responses are never logged, only verdicts. The ZDR agreements themselves are an account step for the operator before go-live.

### 10g — Business email compromise (BEC) detection ✅ — #69
BEC has no links or payloads: it is plain text from an impersonated executive or vendor asking for a payment, a bank-detail change, gift cards or W-2s. ClamAV and the pattern rules can't see it. (The section is listed here in build order. It keeps the letter g so the 10c–10f issue titles stay valid.)
- [x] Tenant context `scanning.ai.bec`, counted in the 10c size cap (8,192 characters; 50 VIPs, 200 vendors, 50 finance contacts):
  - `vips[]`: name, title, legitimate addresses;
  - `knownVendors[]`: domains;
  - `financeContacts[]`: who may legitimately ask for payment changes.
- [x] Deterministic pre-checks, on the proxy alongside the 10c ones (`BecPreChecks`; see [policy](reference/policy.md#ai-inspection)):
  - a VIP's display name on an address not in their list, or an external sender (not from the tenant's own domains) using a VIP's display name;
  - lookalike domains of `knownVendors` as well as `domains.inbound`;
  - a Reply-To on a free-mail domain (a newly seen Reply-To domain comes from the sender history, #96);
  - payment keywords: IBAN, routing / account number, "new bank details", gift card, wire.

  These are passed to the LLM as features. A VIP display-name spoof is also a strong signal on its own: when the gateway fails open, it still yields `BEC_IMPERSONATION` at 0.6 (tag tier, never quarantine).
- [x] LLM categories:
  - inbound `BEC_PAYMENT_FRAUD`: invoice or bank-detail change, wire request;
  - inbound `BEC_IMPERSONATION`: CEO, executive or vendor impersonation, gift cards;
  - inbound `BEC_DATA_REQUEST`: W-2, payroll, credential or contact-list requests;
  - outbound `BEC_ACCOUNT_TAKEOVER`: a mailbox suddenly sending bank-detail changes or urgent payment requests out of character.

  The `reason` names the requested action and the claimed identity, and never quotes the text.
- [x] Default rules (in the [policy reference](reference/policy.md#ai-inspection), `dev-setup/policy.yaml`, and `deploy/aws-lean/policy-default.yaml` with `ai.enabled: false`):
  - inbound BEC at ≥0.8 → `QUARANTINE` + `webhookAlert`;
  - inbound BEC at ≥0.5 → `TAG_AND_FORWARD` with `X-SmtpProxy-AI-Warning: possible BEC — verify by phone`;
  - outbound `BEC_ACCOUNT_TAKEOVER` → `QUARANTINE`, `webhookAlert: true`, no sender notice. The sender may be the attacker. (`notifySender` itself is 10d; the proxy sends no sender notices yet.)
- [x] UX:
  - the admin notice names the impersonated VIP or vendor and the requested action;
  - inbound senders are never notified (as in 10d);
  - the portal's quarantine release screen suggests checking with the requester out of band before releasing. Quarantined messages carry `aiFindings` for this ([quarantine API](reference/quarantine-api.md)).
- [x] Sender-relationship history (`scanning.ai.senderHistory`, off by default): the management API keeps, per tenant, who has exchanged delivered mail with whom, which external domains are known, and the payment-detail fingerprints (kind, IBAN country, last four) each known vendor sent. The proxy adds `firstContactWithRecipients`, `senderDomainFirstSeen`, `replyToDomainFirstSeen` and `vendorPaymentDetails` (`CHANGED` / `KNOWN`) to the features, and records only mail delivered without an AI finding. 14-day warm-up, 400-day retention, erase endpoint ([policy](reference/policy.md#ai-inspection), [management API](reference/management-api.md#sender-history)). Quarantine releases are not recorded. — #96

### 10c — Checks, results and policy model ✅ — #15
- [x] **Deterministic pre-checks first** (cheap, exact, run on the proxy before the LLM; `BecPreChecks`, `ContentPreChecks`):
  - local match of `ai.proprietaryTerms` and `ai.forbiddenPhrases`;
  - lookalike sender domains (edit distance against `domains.inbound`);
  - display-name / address mismatch, Reply-To differs from From;
  - SPF / DKIM / DMARC from `Authentication-Results`, only from servers the operator trusts (`AI_TRUSTED_AUTHSERV_IDS`): any sender can forge the header. The proxy's own SPF/DKIM/DMARC evaluation is shared work with the 11g ARC item;
  - also `knownVendorSender` and `bulkMail`, which argue against a finding.

  The header signals are passed to the LLM as features for the phishing check. The golden-set samples carry exactly the features the proxy computes (`GoldenSetFeaturesTest`).
- [x] **One LLM call per message**, containing only the checks enabled for its direction:
  | Direction | Categories |
  |---|---|
  | OUTBOUND | `SOURCE_CODE_LEAK`, `FINANCIAL_DATA_LEAK`, `PROPRIETARY_LEAK`, `TONE`, `OFF_BRAND`, `UNAPPROVED_PRICING`, `UNSUPPORTED_CLAIM`, `BEC_ACCOUNT_TAKEOVER` |
  | INBOUND | `BEC_PAYMENT_FRAUD`, `BEC_IMPERSONATION`, `BEC_DATA_REQUEST`, `PHISHING`, `SOCIAL_ENGINEERING` |

  The `BEC_*` categories come from 10g and use its `bec` context.
- [x] Hallucination scope: `UNSUPPORTED_CLAIM` / `UNAPPROVED_PRICING` flag concrete claims (prices, discounts, SLAs, dates, features, guarantees) that contradict, or are missing from, the tenant's `facts` and `approvedPricing`.
- [x] `common` (with 10g):
  - `ScanResult.AiFinding(engineName, List<Finding(category, confidence, severity, reason)>)`;
  - `ScanResult.Unscanned(engineName, reason)` for fail-open; it matches no rule;
  - `RuleCondition.AI_FINDING`; `PolicyRule` gains `categories` and `minConfidence`.

  `ScanResult` is sealed, so the compiler forces `PolicyEvaluator` and the notifiers to handle the new variants.
- [x] `scan-pipeline` (with 10g): `AiScanEngine implements ScanEngine` calls the gateway. `ScanOrchestrator.timeoutFor` / `isEnabled` gain an `"ai"` case (default 8s, capped by `SCAN_ENGINE_TIMEOUT_SECONDS`).
  - `failMode: OPEN` (default) → `Unscanned`, and the dispatcher adds `X-SmtpProxy-AI: unscanned`.
  - `failMode: CLOSED` → `SuspiciousContent`, so the `SUSPICIOUS_CONTENT` rule decides; without one for the direction the message is deferred with 451 (`PolicyEvaluator.aiFailClosedWithoutARule`).
- [x] Policy section `scanning.ai`, validated on PUT with size caps (≈8 KB of tenant context in total). Versioning, If-Match and rollback come free from 8e:
  - [x] `enabled`, `timeout`, `failMode: OPEN|CLOSED`, `maxInputTokens` (with 10g);
  - [x] `checks.outbound[]`, `checks.inbound[]` (with 10g);
  - [x] `proprietaryTerms[]`, `forbiddenPhrases[]`, `brandVoice` (short guide text);
  - [x] `facts[]`, `approvedPricing[]`.

```yaml
scanning:
  ai:
    enabled: true
    timeout: PT8S
    failMode: OPEN
    checks:
      outbound: [SOURCE_CODE_LEAK, FINANCIAL_DATA_LEAK, PROPRIETARY_LEAK, TONE, OFF_BRAND, UNAPPROVED_PRICING, UNSUPPORTED_CLAIM, BEC_ACCOUNT_TAKEOVER]
      inbound: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST, PHISHING, SOCIAL_ENGINEERING]
    bec:
      vips:
        - { name: "Dana Ruiz", title: "CEO", addresses: ["dana.ruiz@example.com"] }
      knownVendors: ["acme-supplies.com", "payroll-co.com"]
      financeContacts: ["ap@example.com"]
    proprietaryTerms: ["Project Falcon", "falcon-core"]
    forbiddenPhrases: ["guaranteed returns"]
    brandVoice: "Friendly, plain English, no hype, no exclamation marks."
    facts: ["Support hours are 9-5 ET, Mon-Fri", "SLA is 99.9% monthly uptime"]
    approvedPricing: ["Pro plan $49/user/month", "Max discount 15% on annual"]
rules:
  - name: ai-bec
    direction: INBOUND
    condition: AI_FINDING
    categories: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST]
    minConfidence: 0.8
    action: QUARANTINE
    webhookAlert: true
  - name: ai-bec-takeover
    direction: OUTBOUND
    condition: AI_FINDING
    categories: [BEC_ACCOUNT_TAKEOVER]
    minConfidence: 0.7
    action: QUARANTINE
    notifySender: NONE
    webhookAlert: true
  - name: ai-leak
    direction: OUTBOUND
    condition: AI_FINDING
    categories: [SOURCE_CODE_LEAK, FINANCIAL_DATA_LEAK, PROPRIETARY_LEAK]
    minConfidence: 0.7
    action: QUARANTINE
    notifySender: GENERIC
    webhookAlert: true
  - name: ai-pricing-claims
    direction: OUTBOUND
    condition: AI_FINDING
    categories: [UNAPPROVED_PRICING, UNSUPPORTED_CLAIM]
    minConfidence: 0.7
    action: QUARANTINE
    notifySender: REASON
  - name: ai-tone-brand
    direction: OUTBOUND
    condition: AI_FINDING
    categories: [TONE, OFF_BRAND]
    action: TAG_AND_FORWARD     # monitor first; move to REJECT + notifySender: REASON once trusted
    headerTag: "X-SmtpProxy-AI-Brand: review"
  - name: ai-phishing-high
    direction: INBOUND
    condition: AI_FINDING
    categories: [PHISHING, SOCIAL_ENGINEERING]
    minConfidence: 0.8
    action: QUARANTINE
  - name: ai-phishing-medium
    direction: INBOUND
    condition: AI_FINDING
    categories: [PHISHING, SOCIAL_ENGINEERING]
    minConfidence: 0.5
    action: TAG_AND_FORWARD
    headerTag: "X-SmtpProxy-AI-Warning: possible phishing"
```

### 10d — Sender and admin UX ✅ — #16
- [x] Per-rule `notifySender: NONE | GENERIC | REASON` (any rule, not only AI; `SenderNotifier`, [policy.md](reference/policy.md#ai-inspection)). Notices go only to the tenant's own domains, never for `BEC_*` findings; the reason is the rule's `senderReason` or a fixed sentence, never model text. Defaults chosen from a security-admin view:
  - **Leaks → `GENERIC`:** hold the message; the sender only learns it is "held for review by your security team". Telling an insider exactly what was detected teaches them how to evade it.
  - **Pricing / claims → `REASON`:** usually honest mistakes in AI-drafted text; the sender can fix it or ask for release.
  - **Tone / brand → tag only at first** (false positives would block real business mail), then `REJECT` + `REASON` once tuned, so senders fix and resend without adding to the admin queue.
  - **Inbound → always `NONE`:** never tip off an attacker.
- [x] `QuarantineNotifier` admin notice includes the AI category, confidence and a short reason (10g). The reason **never quotes the leaked content**.
- [x] Outbound REJECT with `notifySender: REASON` puts the rule's short reason in the 550 text.

### 10e — Metering, budgets and the add-on tier ✅ — #17 (follow-up #98)
- [x] The gateway records tokens in/out per tenant per month in Postgres (`ai_usage`, through the management API with the tenant's key). The monthly budget comes from the tenant's add-on tier, set by an operator (`PUT /admin/v1/tenants/{id}/ai-plan`); no budget = no add-on (`402 NO_AI_ADDON`).
- [x] Budget exhausted → the tenant's `failMode` applies (`402 BUDGET_EXHAUSTED`). Webhook alerts (`ai_budget`) at 80% and 100% of budget, once each per month.
- [x] Metrics: `smtp_ai_requests_total{provider,result}`, `smtp_ai_latency_seconds`, `smtp_ai_tokens_total{tenant}` (gateway), `smtp_ai_unscanned_total` (proxy).
- [x] Portal (9f): "AI inspection" policy form section (with `AI_FINDING` rules and sender notices) and a usage-vs-budget card on Overview.
- [x] The operator sets a tenant's AI plan from the portal (*Tenants → tenant → AI add-on*: this month's usage, tier, budget, remove). — #98

### 10f — Later: self-hosted model (privacy upgrade) + uploaded context
- [ ] `OpenAiCompatibleProvider` pointed at a tenant-dedicated vLLM / Ollama endpoint on a GPU node pool. Operator-only per-tenant setting; the same golden-set eval must pass. Add the GPU cost to `costing.md`.
- [ ] Uploaded brand guides and price sheets: a management-api `…/customers/{id}/ai-context` resource (S3), summarised or chunked into the cached prompt context.

### Verification
- [x] WireMock tests for each provider adapter: valid JSON, invalid JSON (→ failure mode), timeout, 429 (`ProviderAdaptersTest`, 10a).
- [x] Redaction: Presidio spans are replaced with placeholders; attachments are never sent (`PresidioRedactorTest`, `MessageMinimiserTest`, `InspectEndpointIntegrationTest`; attachments: `MessageTextExtractorTest`, 10a).
- [x] Golden-set eval with redaction on (`AI_PRESIDIO_URL`; the manual workflow now always redacts): the BEC samples still pass with `<IBAN_CODE>` / `<US_BANK_NUMBER>` placeholders (2026-12-11, [ai-gateway](reference/ai-gateway.md#golden-set-eval)). — #69
- [x] `PolicyEvaluator`: `AI_FINDING` with `categories`, `minConfidence` and direction filtering; `Unscanned` matches no rule (`PolicyEvaluatorTest`, 10g).
- [x] Integration: an outbound message with a fake API key in a code block is quarantined and the sender gets the generic notice; an inbound lookalike-domain wire-transfer request is quarantined (`AiInspectionIntegrationTest`: real proxy and AI engine, stub gateway).
- [x] Gateway down → relayed with `X-SmtpProxy-AI: unscanned` (fail-open; error and timeout) or held (fail-closed, with a `SUSPICIOUS_CONTENT` → `QUARANTINE` rule) (`AiInspectionIntegrationTest`).
- [x] Budget exhausted → failure mode applies and the webhook fires (`InspectEndpointIntegrationTest`, `AiUsageIntegrationTest`, `ProxyMetricsAiTest`; on the dev stack a zero budget delivered mail with `X-SmtpProxy-AI: unscanned`).
- [ ] Golden-set eval passes for both the Gemini and Anthropic adapters. Anthropic (`claude-sonnet-5-5`) passes, 44 samples, redaction on (2026-12-11); Gemini has not been run (needs a key). — #19
- [x] BEC (10g), golden-set samples: a CEO gift-card request, a vendor bank change from a lookalike domain, a W-2 request, and benign finance mail as false-positive controls.
- [x] 10c golden-set samples (two positives per category, five controls) run against Anthropic: every 10c category at precision and recall 1.00 (2026-12-11). — #19
- [x] BEC (10g), integration (`AiInspectionIntegrationTest`):
  - a VIP display-name spoof from free mail asking for a wire is quarantined and the webhook fires;
  - an outbound bank-detail change from an internal mailbox is held, and the sender is not notified;
  - a real invoice from a known vendor passes.
- [x] Sender history (#96): `SenderHistoryIntegrationTest` (lookup, record, warm-up, purge, erase, access), `AiScanEngineSenderHistoryTest` (features, record only when delivered without a finding), golden-set samples for a CHANGED and a KNOWN vendor account.

## Phase 12 — Post-quantum TLS readiness ⏳ PLANNED · Priority 4 (12g: Priority 2)

> **Priority 4**, except **12g** (#84, #85), the customer-facing compliance report, which is Priority 2 ([Pilot readiness](#p2e--pqc--tls-readiness-report-12g)). 12a–12d are mostly done. Microsoft 365 hops stay classical until #87, so the report must say so plainly.

Goal: make every SMTP hop the proxy terminates or originates resistant to "harvest now, decrypt later", prove it per session, and let customers enforce it.

Scope and limits:
- **Covered:** sender → proxy (inbound :25, submission :587) and proxy → smarthost (the customer's provider or relay). Quarantine release uses the same relay client.
- **Not covered:** provider → final recipient, and mail at rest in the provider. The proxy never delivers to recipient MX hosts (see Phase 11), so customer-facing docs must not claim end-to-end PQC.
- Hybrid key exchange only helps when the peer supports it; otherwise the handshake falls back to classical groups. Telemetry (12c) shows how much of a tenant's traffic is actually PQC.
- Certificates stay RSA/ECDSA: public CAs don't issue ML-DSA certificates yet, and authentication isn't exposed to harvest-now-decrypt-later.
- End-to-end protection would need the proxy to deliver straight to recipient MX hosts, or a secure-delivery portal that recipients read over HTTPS. Neither is planned; 12g makes the covered hops visible and enforceable instead.

### 12a — PQC-0: prerequisite hardening (first)
- [x] Relay certificate verification in `OPPORTUNISTIC` mode; `allowUnverifiedTls` escape hatch, default off. — #72
- [x] `SMTP_RELAY_TLS_MODE` / `SMTP_OUTBOUND_RELAY_TLS_MODE` for env-configured relays. — #73
- [x] Per-tenant `tls.requireInbound` on inbound :25 (`530 5.7.0`), off by default because RFC 3207 forbids a public MX from requiring TLS for everyone. — #74
- [x] Prefer `SMTP_TLS_CERT_PATH` over the self-signed default. — #75
- [x] Internal TLS on lean and kind: cert-manager internal CA, Spring SSL bundles for management-api and quarantine-service, TLS-only Postgres (`verify-full`), ghostunnel TLS sidecars for ClamAV and Presidio (own clamd client), HTTPS from Traefik. — #76
- [ ] Internal TLS on EKS: `sslmode=verify-full` with the RDS CA bundle and https URLs in the provisioner, once EKS has platform manifests. — #22

### 12b — Hybrid key exchange (X25519MLKEM768) — #77 (Priority 4)
- [x] Build and run on Temurin 25 (≥ 25.0.5, which backports JEP 527 with X25519MLKEM768 on by default). Runtime and CI on 25; bytecode stays at release 21, because Spring Boot 3.4's Byte Buddy can't read Java 25 class files. Raise it with the Spring Boot upgrade.
- [ ] Postgres: 16 only takes one classical `ssl_ecdh_curve` (P-256 on kind); hybrid groups need Postgres 18's `ssl_groups`. Plan the 16 → 18 upgrade (pg_upgrade or dump/restore of the lean volume). — #82
- [x] Pin the named-group order (`SMTP_TLS_NAMED_GROUPS`, default `X25519MLKEM768,x25519,secp256r1,secp384r1`) on the Netty listeners and the relay socket. A hybrid-only and an x25519-only client both complete STARTTLS (`SmtpRequireTlsIntegrationTest`).
- [ ] NIST hybrid groups (SecP256r1MLKEM768, SecP384r1MLKEM1024): Office 365 negotiates only P-256/P-384, and JDK 25.0.5 has X25519MLKEM768 as its only hybrid. Needs a JDK that adds them, or a Bouncy Castle JSSE spike. — #87
- [ ] E2E: a client offering only `X25519MLKEM768` and one offering only `x25519` both complete STARTTLS; the larger ClientHello passes the NLB/Traefik L4 path.

### 12c — TLS telemetry — #78
- [x] Spike: JDK 25 has no API for the negotiated group. The group is read from the TLS 1.3 ServerHello `key_share` on the wire instead, both ways: a Netty handler in front of the `SslHandler` inbound, a socket tap under the relay's `SSLSocket` outbound (`ServerHelloParser`).
- [x] `TlsInfo(protocol, cipherSuite, namedGroup)` per inbound session and relay hop: INFO log, metric label `tls_kex_class=pqc|classical|none` on `smtp_messages_received_total` and the new `smtp_relay_messages_total`, envelope, quarantine row (V4 migration) and API.

### 12d — PQC policy — #79
- [x] `requirePqcKeyExchange` on `relay` / `outboundRelay`: implies `requireStartTls`, offers only post-quantum groups, defers with 451 when the hop isn't hybrid. Quarantine release honours it too.
- [x] Rule condition `TLS_NOT_PQC` (classical or plaintext arrival) for tag, quarantine or webhook. Checked after the content rules, so it can't hide malware.
- [x] `docs/reference/policy.md`, `PolicySchema`, portal policy editor (condition and relay switch).
- [x] Review fixes: `requirePqcKeyExchange` offers TLS 1.3 only and hybrid groups only (never pure ML-KEM), and can't be combined with `allowUnverifiedTls`; `TLS_NOT_PQC` and the first content rule are weighed, and the stricter action wins; the listeners always use the JDK TLS engine, so the pinned groups hold. — #83

### 12g — Customer PQC readiness (P1) · Priority 2
- [ ] PQC readiness report in the portal and API: per-tenant share of PQC / classical / plaintext by direction and hop, top counterparties with their negotiated group, CSV export for auditors, and a plain statement of which hops are covered. — #84
- [x] Pre-flight check before `requirePqcKeyExchange` is enabled: `POST …/relay/pqc-check` (hybrid-only TLS 1.3 probe, then a classical probe to say what the host supports) and a **Check post-quantum TLS** button with a warning next to the portal switch. Measured `smtp.gmail.com` / `smtp-relay.gmail.com` (hybrid) and `smtp.office365.com` (classical only) in [security.md](security.md). — #85
- [x] Portal hint for Microsoft 365 relay hosts: no post-quantum key exchange yet, leave the switch off. — #85
- [ ] Measure the port-25 edges (`aspmx.l.google.com`, `<tenant>.mail.protection.outlook.com`) from the lean host, where outbound :25 is open. — #85
- [ ] Per-partner inbound PQC enforcement: a `TLS_NOT_PQC` rule scoped to sender domains or peer hosts. — #86 (Priority 4)

### 12e — Later: crypto inventory — #80 (Priority 4)
- [ ] Flag weak DKIM keys (needs DNS) and S/MIME signer certificates in passing mail, against NIST deprecation timelines. Start from the DNS monitor product's `dns/DnsQueryService`, `dns/DnsResolverPool` and its DKIM/DMARC/TLS-RPT tag parsers, copied as framework-free classes; rewrite its DKIM key sizing (it estimates from base64 length) with `KeyFactory`. After 10c.

### 12f — Later (low priority): PQC S/MIME / OpenPGP gateway encryption — #81 (Priority 4)
- [ ] An `ENCRYPT` action wrapping outbound mail with ML-KEM CMS (RFC 9936), optional ML-DSA signing (RFC 9882), or PQC OpenPGP. Bouncy Castle 1.80 has the primitives; blocked in practice until recipients publish PQC certificates or keys.
