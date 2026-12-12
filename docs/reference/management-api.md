# Management API reference

management-api is the Spring Boot service that stores customers, policies, SMTP users and API keys, serves the portal, and provisions tenant proxies. Interactive docs: `/swagger-ui.html`; OpenAPI 3.1 at `/v3/api-docs`.

## Authentication

### API keys

| Key | Held by | Can do |
|---|---|---|
| Operator key (`MANAGEMENT_API_KEY`) | You and your sales tooling | Everything: customers, policies, tenant provisioning, tenant keys |
| Tenant key (`smpk_…`) | One customer's smtp-proxy (Secret `policy-api-key` on EKS, `smtp-proxy-<customer>-policy-api-key` on lean) | `GET /api/v1/policies/<its own customer>`, `GET /api/v1/customers/<its own customer>/smtp-users/credentials`, `GET /api/v1/customers/<its own customer>/key-check`, and `GET`/`POST /api/v1/customers/<its own customer>/ai-usage` only. The proxy also presents it to the [ai-gateway](ai-gateway.md#authentication) |
| Policy-reader key (`MANAGEMENT_POLICY_READER_KEY`) | quarantine-service (`QUARANTINE_POLICY_API_KEY`) | `GET /api/v1/policies/<any customer>` only, to route releases. Lean creates it in SSM (`policy-reader-key`) and wires both services; on EKS set both env vars yourself |

`MANAGEMENT_API_KEY` is required: it has no default, and management-api refuses to start without it. Keys are compared in constant time. The `QUARANTINE_API_KEY` that management-api sends to quarantine-service has no default either.

`tenant-up` (EKS) and `deploy.sh` (lean) issue the tenant key automatically. To manage keys yourself with the operator key:

```bash
# issue (the key is shown once; store it in the proxy's Secret)
curl -X POST -H "X-API-Key: $OPERATOR_KEY" localhost:8080/admin/v1/tenants/acme/api-keys
# list (prefix only, never the key)
curl -H "X-API-Key: $OPERATOR_KEY" localhost:8080/admin/v1/tenants/acme/api-keys
# revoke
curl -X DELETE -H "X-API-Key: $OPERATOR_KEY" localhost:8080/admin/v1/tenants/acme/api-keys/<id>
```

`GET /api/v1/customers/{id}/key-check` answers `204` to that tenant's own live key and 401/403 to anything else, the operator key included. The ai-gateway forwards the key a proxy presented to it and trusts the answer (cached for 60 s), so revoking a key here also locks it out of the gateway.

To rotate a key: issue a new one, replace the Secret, restart the proxy (`kubectl rollout restart`), then revoke the old one. Deleting a customer revokes all of its keys.

### Portal logins (OIDC)

People log in to the portal with an OIDC identity provider (Cognito assumed) and call the API with `Authorization: Bearer <access token>`. Keys keep working for machines. A request with both a key and a bearer token gets 400. Logins are off until `PORTAL_OIDC_ISSUER_URI` is set.

| Login | How it's recognised | Can do |
|---|---|---|
| Operator user | Member of the operator group (`cognito:groups` contains `operators`) | Same as the operator key. Recorded in policy history as `operator:<username>`; `X-Actor` is ignored |
| Customer user | `customer_id` claim naming one tenant | Its **own** tenant only: read its customer record; read, write, validate and restore its policy (which holds domains, limits and the webhook) and test-send its webhook; manage its SMTP users; read its audit log and policy status. Not: other tenants, customer create/delete or list, `/admin/v1/**`, policy DELETE, or the SMTP credential hashes. Recorded as `user:<username>` |
| Anything else | Valid token, no group, no valid claim | Only `GET /api/v1/me` (role `NONE`) |

`GET /api/v1/me` returns `{role, customerId, username}` for any caller, so the portal can choose its screens.

| Env var | Default | Meaning |
|---|---|---|
| `PORTAL_OIDC_ISSUER_URI` | (blank: logins off) | e.g. `https://cognito-idp.<region>.amazonaws.com/<poolId>`; checked against `iss` |
| `PORTAL_OIDC_AUDIENCES` | (required when the issuer is set) | Portal app client id(s), comma-separated. A token passes if its `aud` or `client_id` matches |
| `PORTAL_OIDC_JWK_SET_URI` | discovered from the issuer | Signing keys; keys are fetched on first use, so startup doesn't need the IdP |
| `PORTAL_OIDC_CUSTOMER_ID_CLAIM` | `customer_id` | Claim binding a user to a tenant |
| `PORTAL_OIDC_GROUPS_CLAIM` | `cognito:groups` | Claim listing groups |
| `PORTAL_OIDC_OPERATOR_GROUP` | `operators` | Group whose members are operators |
| `PORTAL_OIDC_USERNAME_CLAIM` | `username` | Name recorded in audit history (falls back to `email`, then `sub`) |

**Cognito setup, and what keeps it safe:**
- Put operators (owner, sales) in the `operators` group. Only pool admins can change group membership.
- Store each customer user's tenant in a custom attribute (e.g. `custom:customerId`) and **remove it from the app client's writable attributes**. If users can write it, they can pick any tenant.
- Cognito access tokens carry neither `aud` nor custom attributes. Add a pre-token-generation trigger (V2, which needs the Essentials feature plan) that copies `custom:customerId` into the access token as `customer_id`. Without it every customer user is `NONE`.
- Use the access token, not the ID token, as the bearer token.

## AI usage and budget

The AI add-on (Phase 10e). The operator sets each tenant's tier and monthly token budget; the ai-gateway reads and reports usage with the tenant's key ([budgets](ai-gateway.md#budgets-and-metering)).

```bash
# operator: give acme the add-on (tier is a free label; monthlyTokens null removes the add-on)
curl -X PUT -H "X-API-Key: $OPERATOR_KEY" -H 'Content-Type: application/json' \
     --data '{"tier":"standard","monthlyTokens":2000000}' localhost:8080/admin/v1/tenants/acme/ai-plan
# operator, portal user of acme, or acme's tenant key: this month (UTC)
curl -H "X-API-Key: $OPERATOR_KEY" localhost:8080/api/v1/customers/acme/ai-usage
# {"customerId":"acme","month":"2026-12","tier":"standard","monthlyTokens":2000000,"inputTokens":812004,
#  "outputTokens":20311,"usedTokens":832315,"requests":1490,"percentUsed":41,"exhausted":false}
```

- `POST /api/v1/customers/{id}/ai-usage` with `{"inputTokens":…,"outputTokens":…}` adds one call (0 to 2,000,000 each). Only the tenant's own key may report; it can only add to its own meter.
- No budget means no add-on: `exhausted` is true and the gateway refuses the tenant (`NO_AI_ADDON`).
- When a report takes usage to 80% or 100% of the budget, the tenant's policy webhook gets one signed event per threshold per month:
  `{"event":"ai_budget","customerId":"acme","percent":80,"month":"2026-12","usedTokens":1600123,"monthlyTokens":2000000,"exhausted":false,"timestamp":"…"}`.
  It goes through the same address checks as the webhook test. Raising the budget re-arms the thresholds above the new level.
- Changing the plan is audited as `AI_PLAN_UPDATE`. Usage rows are removed with the customer.
- Operators can also set the plan from the portal: *Tenants → tenant → AI add-on*.

## Sender history

Who each tenant has exchanged delivered mail with, for the BEC checks (#96; what it is for and what is kept: [policy reference](policy.md#ai-inspection), "Sender history"). Kept in the tenant's schema only when its policy sets `scanning.ai.senderHistory`. Addresses travel in request bodies, never in URLs.

```bash
# the tenant's proxy (tenant key only): before the AI call on an inbound message
curl -X POST -H "X-API-Key: $TENANT_KEY" -H 'Content-Type: application/json' \
     --data '{"sender":"billing@acme-supplies.com","recipients":["ap@acme.com"],"senderDomain":"acme-supplies.com",
              "replyToDomain":null,"vendor":"acme-supplies.com","payment":["IBAN:GB:5432"]}' \
     localhost:8080/api/v1/customers/acme/sender-history/lookup
# {"learning":false,"contactKnown":true,"senderDomainKnown":true,"replyToDomainKnown":null,"vendorPayment":"CHANGED"}

# the tenant's proxy (tenant key only): after delivering a message with no AI finding → 204
curl -X POST -H "X-API-Key: $TENANT_KEY" -H 'Content-Type: application/json' \
     --data '{"external":["billing@acme-supplies.com"],"internal":["ap@acme.com"],"domains":["acme-supplies.com"],
              "vendor":"acme-supplies.com","payment":["IBAN:GB:5432"]}' \
     localhost:8080/api/v1/customers/acme/sender-history/observations

# operator or a portal user of acme: counts, and erase (audited as SENDER_HISTORY_CLEAR)
curl -H "X-API-Key: $OPERATOR_KEY" localhost:8080/api/v1/customers/acme/sender-history
# {"startedAt":"2026-12-11T20:00:00Z","learning":true,"contacts":412,"domains":96,"vendorPaymentDetails":7,
#  "warmupDays":14,"retentionDays":400}
curl -X DELETE -H "X-API-Key: $OPERATOR_KEY" localhost:8080/api/v1/customers/acme/sender-history
```

- At most 50 addresses per list and 10 payment fingerprints; addresses are lower-cased. A fingerprint must look like `IBAN:GB:1234`, `ACCT:1234`, `ROUTING:1234` or `SORT:1234`; anything longer (a full number) is refused with 400.
- `vendorPayment`: `KNOWN` when every fingerprint is on record for the vendor, `CHANGED` when one isn't, null when the vendor has none on record or none were asked about.
- `learning` is true for `SENDER_HISTORY_WARMUP_DAYS` (default 14) after the first record, and after an erase. Rows not seen for `SENDER_HISTORY_RETENTION_DAYS` (default 400) are purged every `SENDER_HISTORY_PURGE_INTERVAL_HOURS` (default 24; 0 turns the purge off).

## SMTP AUTH users

Submission-port users are managed per tenant in the management API. It stores only bcrypt hashes. The tenant's proxy fetches the usernames and hashes with its tenant key, on the same 60s ETag'd poll as the policy, and checks AUTH PLAIN/LOGIN against them locally.

```bash
# create (omit "password" to have one generated and returned once)
curl -X POST -H "X-API-Key: $OPERATOR_KEY" -H 'Content-Type: application/json' \
  -d '{"username":"scanner@acme.com","password":"at-least-12-chars"}' \
  localhost:8080/api/v1/customers/acme/smtp-users
curl -H "X-API-Key: $OPERATOR_KEY" localhost:8080/api/v1/customers/acme/smtp-users            # list, paged (no hashes; ?q= filters)
curl -X PUT -H "X-API-Key: $OPERATOR_KEY" localhost:8080/api/v1/customers/acme/smtp-users/scanner@acme.com/password   # reset (generated)
curl -X DELETE -H "X-API-Key: $OPERATOR_KEY" localhost:8080/api/v1/customers/acme/smtp-users/scanner@acme.com
```

- When the proxy gets its policy from the management API, AUTH is **always required** on submission. With no users, nobody can send. Deleting the last user never turns the port into an open relay.
- Until the first user list loads (for example, the API is down at startup), AUTH answers `454 4.7.0`, a temporary failure, so clients retry.
- Passwords must be 12 characters to 72 bytes. bcrypt ignores anything past 72 bytes, so longer passwords are rejected rather than silently cut short.
- **Password guessing is throttled** on the proxy:
  - After 10 failures from one client address (an IPv6 /64) within 15 minutes, that address is locked out for the rest of the window. AUTH then answers `421 4.7.0` without checking the password, even a correct one, and closes the connection.
  - A connection is closed after 3 failures.
  - At most 2 × CPUs bcrypt checks run at once, so a flood of attempts can't take every core.

  Failures count per address, not per user, so guessing from elsewhere can't lock a real user out. The limits are in [configuration](configuration.md) (`SMTP_AUTH_*`); `smtp_auth_attempts_total` counts the results. The proxy must see real client addresses: the Helm chart sets `service.externalTrafficPolicy: Local`. A load balancer that rewrites source addresses would make all clients share one counter.
- `SMTP_AUTH_CREDENTIALS` still works alongside API users, for dev and break-glass access.
- Changes reach the proxy within one refresh interval (`SMTP_POLICY_REFRESH_SECONDS`).

## Browser-facing API (portal)

What the portal relies on, beyond logins (Phase 9c):

- **CORS.** `PORTAL_CORS_ALLOWED_ORIGINS` lists the exact origins that may call the API from a browser, comma-separated, e.g. `https://portal.example.com`. It is blank by default, so no cross-origin calls are allowed. The lean deployment serves the portal from the API's own host and needs none; CloudFront hosting must list its domain.
  - Entries must be bare `http(s)://host[:port]` origins. `*`, paths and trailing slashes fail startup.
  - Browsers may send `Authorization`, `Content-Type`, `If-Match` and `If-None-Match`. They may not send `X-API-Key`: keys never belong in a browser.
  - Responses expose `ETag`, `X-Policy-Version`, `Location` and `Retry-After`. Credentials mode is off, because the token travels in a header.
- **Policy schema.** `GET /api/v1/schemas/customer-policy` (public) serves the JSON Schema (2020-12) of the policy, for the editor's autocomplete and inline errors. The same schema is `#/components/schemas/CustomerPolicy` in `/v3/api-docs`, which is now OpenAPI 3.1. It is generated from the model the proxy loads, so it can't drift. PUT and validate still run the proxy's loader, which checks more than the schema can.
- **Validation errors.** A policy the proxy wouldn't load gets `400 application/problem+json`. The response has `detail` (the same text as before) and `errors: [{pointer, message, line?, column?}]`. `pointer` is a JSON Pointer such as `/rules/0/action`. For a block whose own checks failed, e.g. `/quarantine` with `retentionDays` out of range, it names the block. `412` and `428` are problem details as well.
- **Preconditions.** Portal logins must send `If-Match: <ETag>` on policy PUT, restore and DELETE, or `If-None-Match: *` to create the first policy. Without either the write gets **428**. Keys (scripts, CI) may still write unconditionally. `If-None-Match: *` when a policy already exists gets 412 with the current ETag.
- **Webhook test send.** `POST /api/v1/policies/{id}/webhook/test` (operators and the tenant's users) sends one sample payload with `"test": true` to the saved policy's `webhook.url`, signed like a real alert when `webhook.secret` is set. It returns `{url, delivered, statusCode, error, signed, durationMs}`, never the receiver's body. It answers 409 when no webhook is saved and 429 (with `Retry-After`) when the tenant tested within `WEBHOOK_TEST_MIN_INTERVAL` (default `PT5S`).
  - The API connects from inside the cluster, so URLs resolving to loopback, private, link-local (cloud metadata), CGNAT or other internal addresses are refused. Redirects aren't followed.
  - `WEBHOOK_TEST_ALLOW_PRIVATE_ADDRESSES=true` lifts the address check; use it only in development.
  - The check runs in the HTTP client's DNS resolver, on the addresses the request then connects to, so a name that resolves differently between check and connect (DNS rebinding) is refused too. The proxy's live webhooks use the same guard (`WebhookAddressGuard`).
- **Relay post-quantum check.** `POST /api/v1/policies/{id}/relay/pqc-check` with `{"host": "...", "port": 25}` (operators and the tenant's users; port 0 or omitted means 25) is the pre-flight check for `requirePqcKeyExchange` (Phase 12g, #85). It takes the host from the body, so an unsaved edit can be checked.
  - It speaks SMTP up to STARTTLS and completes a TLS 1.3 handshake offering only the hybrid groups, with the certificate verified, then sends QUIT. No mail is sent.
  - When that fails, a second handshake with the usual groups reports what the host does support.
  - It returns `{host, port, postQuantum, protocol, cipherSuite, namedGroup, error, durationMs}`. `postQuantum: true` means the switch is safe to turn on. `error` is a short reason: the SMTP reply code and the step it answered, never the server's own text.
  - The EHLO name is the tenant's proxy hostname from its deployment. Some relays, Gmail's among them, refuse `localhost` with 421. Without a deployment it uses `RELAY_CHECK_EHLO_NAME`, or else the API host's own name.
  - The check runs from the management API, not the tenant's proxy, so a relay that only accepts the proxy's address may answer differently.
  - Same guards as the webhook test: internal addresses are refused unless `RELAY_CHECK_ALLOW_PRIVATE_ADDRESSES=true` (development only), and there is one check per tenant per `RELAY_CHECK_MIN_INTERVAL` (default `PT5S`; 429 with `Retry-After`). The connect and read timeout is `RELAY_CHECK_TIMEOUT` (default `PT10S`).
- **Paging.** `/customers` (operators; `?q=` matches id or name), `…/policies/{id}/versions` and `…/smtp-users` (`?q=` on username) return `{content, page}`, as described under [Paging](quarantine-api.md) in the Quarantine API reference. This is a breaking change from bare arrays. `…/smtp-users/credentials` stays a plain, complete array for the proxy.
- **Quarantine through the API** (Phase 9d). `/api/v1/quarantine/{customerId}/**` on management-api lists, shows (metadata and headers), releases and deletes quarantined mail for operators and the tenant's own users, so the portal needs only the management API's origin and never the quarantine key. It forwards to `QUARANTINE_ADMIN_URL` with `QUARANTINE_API_KEY`, both already set in the lean and kind manifests; on EKS set them on management-api yourself. `QUARANTINE_PASS_THROUGH_TIMEOUT` (default `PT2M`) bounds one call, long enough for a bulk release of 100 messages. See [Through the management API](quarantine-api.md#through-the-management-api).

## Portal visibility (audit log, applied policy, tenant list)

Phase 9e. Nothing to configure beyond the two optional settings at the end.

**Audit log.** Changes to a tenant are recorded in `public.audit_events` with the actor (`operator`, `operator:<X-Actor or login>`, `user:<login>`, or `system` for provisioning Job outcomes). Where the change is local, the entry is written in the same transaction, so a refused or failed change leaves no entry.

| Action | Recorded when |
|---|---|
| `CUSTOMER_CREATE`, `CUSTOMER_UPDATE` (only when a field changed; `details.changed` names the fields), `CUSTOMER_DELETE` | Customer PUT/DELETE, or the reconciler finishing a customer delete |
| `CUSTOMER_DELETE_REQUESTED` | Customer DELETE with a deployment (teardown started) |
| `POLICY_UPDATE`, `POLICY_RESTORE`, `POLICY_DELETE` | `target` is `v<n>`; `details`: `version`, `previousVersion`, `restoredFrom`, `contentType` |
| `SMTP_USER_CREATE`, `SMTP_USER_PASSWORD_RESET`, `SMTP_USER_DELETE` | `target` is the username; `details.passwordGenerated`. Never a password or hash |
| `API_KEY_ISSUE`, `API_KEY_REVOKE` | `target` is the key prefix; `details.keyId` |
| `DEPLOYMENT_APPLY`, `DEPLOYMENT_REMOVE` | Operator started a Job; `details` has hostname, relay, ports, attempt |
| `DEPLOYMENT_READY`, `DEPLOYMENT_FAILED`, `DEPLOYMENT_REMOVED`, `DEPLOYMENT_REMOVE_FAILED` | Actor `system`; `details.message` is the start of the Job's message (500 characters) |
| `TENANT_STORAGE_PROVISION`, `TENANT_STORAGE_DEPROVISION` | `/admin/v1/tenants/<id>` (deploy scripts) |
| `QUARANTINE_RELEASE`, `QUARANTINE_DELETE` | Through the management API, only when quarantine-service did it. A bulk call is one entry with `details.ids` (the ones that succeeded), `requested` and a count per result |

- `GET /api/v1/customers/<id>/audit`: one tenant, for operators and that tenant's users. `GET /admin/v1/audit`: all tenants, operators only, `?customerId=` to narrow.
- Both are paged like the other lists (newest first; sortable by `occurredAt`, `action`, `actor`, `customerId`). Filters: `action` (repeatable), `actor` (case-insensitive substring), `from` / `to` (ISO-8601, `to` exclusive).
- Entries are kept when the customer is deleted, and nothing prunes them yet.
- Not recorded: policy validate, webhook test sends, reads.

**Applied vs. current policy.** The API learns what each proxy runs from the proxy's own polls with its tenant key. The proxy sends the ETag of the policy it loaded as `If-None-Match`, so a 304 means it runs the current version. Nothing changes on the proxy, and portal or quarantine-service reads don't count.

`GET /api/v1/policies/<id>/status` (operators and the tenant's users) returns `{state, currentVersion, currentEtag, appliedVersion, appliedEtag, deliveredVersion, deliveredAt, lastPolledAt}`. `state` is one of:
- `NO_POLICY`: nothing stored.
- `NEVER_POLLED`: no proxy has fetched it with a tenant key yet; lean primary tenants installed before 8b, or proxies reading the ConfigMap only, stay here.
- `OFFLINE`: no poll for `POLICY_SYNC_OFFLINE_AFTER`.
- `PENDING`: the proxy runs another version, or hasn't confirmed the one it was just handed. It confirms on its next poll (60 s by default).
- `UP_TO_DATE`.

A restore that brings back an older body is matched by content, so it reads as up to date once the proxy holds that body again. With several replicas of one proxy on different versions (mid-rollout), the status follows whichever polled last.

**Operator tenant list.** `GET /admin/v1/tenants` (operators) pages the customers like `/api/v1/customers` (same sort fields and `?q=`). Each row adds `deployment` (`status`, hostname, ports, attempt, `requestedBy`, `updatedAt`, `hasMessage`; `null` when the proxy isn't managed through the API) and `policy` (the status above). `?deployment=` filters by status, repeatable or comma-separated, with `NONE` for customers without a deployment. The Job's message itself is on `GET /admin/v1/tenants/<id>/deployment`.

| Env var | Default | Meaning |
|---|---|---|
| `POLICY_SYNC_TOUCH_INTERVAL` | `PT2M` | An unchanged poll is written at most this often. A change is always written |
| `POLICY_SYNC_OFFLINE_AFTER` | `PT10M` | No poll for this long shows `OFFLINE`. Keep it above the touch interval plus the proxy's poll interval |

## Automated provisioning

Operators create and remove a customer's smtp-proxy through management-api instead of running scripts. The API starts a one-shot Kubernetes Job from the `tenant-provisioner` image (helm, kubectl, AWS CLI and the chart, built by CI from `deploy/provisioner/`). It records the outcome as the deployment's status.

```bash
# 1. customer record + storage (as before)
curl -X PUT -H "X-API-Key: $OPERATOR_KEY" -H 'Content-Type: application/json' \
  -d '{"displayName":"Acme","contactEmail":"it@acme.example"}' $API/api/v1/customers/acme
# 2. the proxy: 202 at once, status PENDING
curl -X PUT -H "X-API-Key: $OPERATOR_KEY" -H 'Content-Type: application/json' \
  -d '{"hostname":"mail.acme.example","relayHost":"acme-example.mail.protection.outlook.com"}' \
  $API/admin/v1/tenants/acme/deployment
# 3. poll until READY (or FAILED, with the Job's error in "message")
curl -H "X-API-Key: $OPERATOR_KEY" $API/admin/v1/tenants/acme/deployment
```

| Request | Effect |
|---|---|
| `PUT /admin/v1/tenants/<id>/deployment` | Create or update the proxy. Body: `hostname`, `relayHost` (required); `relayPort` (25); `smtpPort` + `submissionPort` (optional, both or neither). Repeat it to retry a `FAILED` run or change settings. |
| `GET /admin/v1/tenants/<id>/deployment`, `GET /admin/v1/deployments` | Status `PENDING` / `READY` / `FAILED` / `REMOVING` / `REMOVE_FAILED`, the Job's last message, ports, attempt, who asked. `GET /admin/v1/tenants` pages every customer with this status (see [Portal visibility](#portal-visibility-audit-log-applied-policy-tenant-list)). |
| `DELETE /admin/v1/tenants/<id>/deployment` | Remove the proxy and keep the customer. |
| `DELETE /api/v1/customers/<id>` | With a deployment: remove the proxy (202), then the reconciler drops the tenant's storage, keys and customer row. Without one: as before (204). |

Only one Job per customer runs at a time (otherwise 409). Each Job runs once (`backoffLimit: 0`), every step in it is idempotent, and a stuck Job is killed after 30 minutes and reported `FAILED`. The API checks running Jobs every 10 seconds.

**Ports.** Each tenant's public SMTP and submission ports are unique across tenants (409 otherwise). On lean the default is 25/587, but those belong to the primary tenant from `lean.env` (reserved through `PROVISIONING_RESERVED_PORTS`), so give API-provisioned lean tenants their own ports and open them with `lean-up.sh open-port`. On EKS the API assigns the next free pair from `PROVISIONING_PORT_BASE` (2500, 2501, 2502, …) and the Job creates the NLB listeners.

**Who can do what.** management-api may only create and read Jobs and list their Pods. The Jobs' ServiceAccount `tenant-provisioner` holds the rights to install the chart; on EKS that includes creating namespaces (cluster-wide) and, through IRSA, managing `spx-*` target groups and the shared NLB's listeners. The Jobs call back to the API with the **provisioner key**, which can only issue tenant keys (`MANAGEMENT_PROVISIONER_KEY`).

**Lean:** wired by `lean-up.sh deploy` (SSM `provisioner-key`, `k8s/15-tenant-provisioner.yaml`, env in `k8s/20-management-api.yaml`). The primary tenant is still installed by `host/deploy.sh`.

**EKS:** run `bootstrap-aws.sh provisioner-up` after `shared-nlb-up`, then set the env it prints on the management-api Deployment.
- The automated path skips the per-tenant IRSA role and `db-credentials` Secret that `tenant-up` creates: the smtp-proxy chart uses neither.
- It copies the **shared** quarantine key into the tenant namespace. `tenant-up` generates a random per-tenant key, which quarantine-service would reject.
- Namespaces are `smtp-<id with _ → ->`. Target groups are `spx-<port>` (target group names are capped at 32 characters), tagged with the customer.
- The Job refuses to reuse a listener port or target group that belongs to someone else. That includes tenants onboarded by hand with `tenant-tg-up`, whose hashed ports the API doesn't know about. Reserve those ports with `PROVISIONING_RESERVED_PORTS`.

| management-api env | Default | Meaning |
|---|---|---|
| `PROVISIONING_ENABLED` | `false` | Off: the deployment endpoints answer 409 and customer DELETE behaves as before |
| `PROVISIONING_TARGET` | `LEAN` | `LEAN` or `EKS` |
| `PROVISIONING_IMAGE` | `ghcr.io/lehaneya/tenant-provisioner:latest` | Job image |
| `PROVISIONING_NAMESPACE` | the pod's namespace | Where Jobs run |
| `PROVISIONING_KEY_SECRET` / `_KEY` | `tenant-provisioner` / `provisioner-key` | Secret with the provisioner key, mounted into the Job |
| `PROVISIONING_MANAGEMENT_API_URL` | `http://management-api:8080` | How the Job reaches the API |
| `PROVISIONING_RESERVED_PORTS` | (none) | Ports never handed out, comma-separated |
| `PROVISIONING_PORT_BASE` | `2500` | EKS: first NLB port |
| `MANAGEMENT_PROVISIONER_KEY` | (blank: disabled) | The provisioner key itself |
