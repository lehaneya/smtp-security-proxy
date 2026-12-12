# Configuration reference

Every service is configured through environment variables. This page has the full smtp-proxy list; the other services' settings are documented next to the feature they control, linked below.

## smtp-proxy

Defaults are the values in `ProxyConfig.java` / `ScanPipelineConfig.java`. They suit local development, so set every value explicitly in production.

| Variable | Default | Description |
|---|---|---|
| `SMTP_HOSTNAME` | `localhost` | Advertised hostname in SMTP banner |
| `SMTP_PORT` | `2525` | Inbound SMTP listener (`25` in production) |
| `SMTP_SUBMISSION_PORT` | `2587` | Outbound submission listener (`587` in production) |
| `SMTP_RELAY_HOST` | `localhost` | Upstream MTA for **inbound** mail (customer's MTA). A policy `relay` block overrides it; see [Relay routing](policy.md#relay-routing) |
| `SMTP_RELAY_PORT` | `2526` | Upstream MTA port for inbound mail |
| `SMTP_OUTBOUND_RELAY_HOST` | — | Smarthost for **outbound** mail. A policy `outboundRelay` block overrides it; unset = use the inbound relay |
| `SMTP_OUTBOUND_RELAY_PORT` | — | Smarthost port; unset = use `SMTP_RELAY_PORT` |
| `SMTP_RELAY_TLS_MODE` | `OPPORTUNISTIC` | STARTTLS towards `SMTP_RELAY_HOST`: `NONE`, `OPPORTUNISTIC` or `REQUIRED`; see [Relay routing](policy.md#relay-routing). An unknown value stops startup |
| `SMTP_OUTBOUND_RELAY_TLS_MODE` | `SMTP_RELAY_TLS_MODE` | The same for `SMTP_OUTBOUND_RELAY_HOST` |
| `SMTP_RELAY_CLIENT_CERT_PATH` | — | PEM certificate chain (leaf first) that every relay hop presents when the upstream asks for a client certificate, for example a Microsoft 365 connector. Set it together with `SMTP_RELAY_CLIENT_KEY_PATH`; see [Client certificate](policy.md#client-certificate). A missing pair, an unreadable file or a key that doesn't match stops startup. The Helm chart's `smtp.relay.clientCertSecretName` mounts a `kubernetes.io/tls` Secret and sets both |
| `SMTP_RELAY_CLIENT_KEY_PATH` | — | Its private key: unencrypted PKCS#8 (`-----BEGIN PRIVATE KEY-----`), RSA, EC or Ed25519 |
| `SMTP_AUTH_CREDENTIALS` | — | `user:pass,user2:pass2` (plaintext, for dev). When set, AUTH is required on the submission port. Production users live in the management API; see [SMTP AUTH users](management-api.md#smtp-auth-users) |
| `SMTP_AUTH_MAX_FAILURES` | `10` | Failed AUTH attempts allowed per client address (IPv6: per /64) within `SMTP_AUTH_LOCKOUT_SECONDS`. One more locks the address out: AUTH answers `421 4.7.0` without checking the password and closes the connection. See [AUTH throttling](management-api.md#smtp-auth-users) |
| `SMTP_AUTH_LOCKOUT_SECONDS` | `900` | Counting window, which is also how long a lockout lasts |
| `SMTP_AUTH_MAX_FAILURES_PER_SESSION` | `3` | Failed AUTH attempts after which the connection is closed (`421 4.7.0`) |
| `SMTP_AUTH_MAX_CONCURRENT_CHECKS` | 2 × CPUs (min 2) | bcrypt checks running at once. An attempt that waits more than 5s for a slot gets `454 4.7.0` |
| `SMTP_MAX_MESSAGE_BYTES` | `26214400` | Max message size (25 MB). Enforced during DATA (`552 5.3.4`) and the ceiling for a policy's `limits.maxMessageBytes` |
| `SMTP_TEMP_DIR` | system tmpdir | Temp spool directory |
| `SMTP_TLS_ENABLED` | `true` | Enable STARTTLS / implicit TLS |
| `SMTP_TLS_CERT_PATH` | — | Path to TLS certificate PEM |
| `SMTP_TLS_KEY_PATH` | — | Path to TLS private key PEM |
| `SMTP_TLS_NAMED_GROUPS` | `X25519MLKEM768,x25519,secp256r1,secp384r1` | TLS key-exchange groups, in order of preference, for the SMTP listeners and the relay client (quarantine-service's relay reads it too). The hybrid post-quantum group comes first; classical groups stay for peers without it. Groups the JDK doesn't support are skipped with a warning; none left stops startup. Pure ML-KEM groups (without a classical share) are accepted with a warning, but a relay with `requirePqcKeyExchange` offers only the hybrid ones. Needs JDK 25.0.5+ for `X25519MLKEM768`. The listeners always use the JDK TLS engine, which honours this list |
| `SMTP_TLS_SELF_SIGNED` | `true` | Generate a self-signed cert at startup when neither `SMTP_TLS_CERT_PATH` nor `SMTP_TLS_KEY_PATH` is set; configured paths always win |
| `SMTP_POLICY_FILE` | — | Path to policy YAML file |
| `SMTP_POLICY_API_URL` | — | Management API URL for policy pull |
| `SMTP_POLICY_REFRESH_SECONDS` | `60` | Policy refresh interval |
| `SMTP_NOTIFICATION_FROM` | `postmaster@<SMTP_HOSTNAME>` | Sender of quarantine notices to the policy's `quarantine.adminNotificationEmail`, and of the notices rules with `notifySender` send to outbound senders |
| `SCAN_ENGINE_TIMEOUT_SECONDS` | `30` | Per-engine scan timeout, and the ceiling for a policy's `scanning.<engine>.timeout` |
| `SMTP_QUARANTINE_DIR` | `<tmpdir>/smtp-quarantine` | Local quarantine fallback (dev only) |
| `SMTP_METRICS_PORT` | `8080` | Prometheus metrics port |
| `CLAMAV_HOST` | `localhost` | ClamAV clamd host |
| `CLAMAV_PORT` | `3310` | ClamAV clamd port |
| `CLAMAV_TLS` | `false` | Talk to clamd over TLS (to a TLS sidecar in front of it), verifying its certificate; see [Internal TLS](../security.md#internal-tls) |
| `PRESIDIO_ANALYZER_URL` | `http://localhost:5001` | Presidio analyzer REST URL (`https://presidio-analyzer:3443` on lean and kind) |
| `AI_GATEWAY_URL` | — | [ai-gateway](ai-gateway.md) base URL (`https://ai-gateway:8443` on lean). Used only for tenants whose policy enables [`scanning.ai`](policy.md#ai-inspection); unset, their AI checks fail with the policy's `failMode` |
| `AI_TRUSTED_AUTHSERV_IDS` | — | Comma-separated authserv-ids (e.g. `mx.acme.com`) whose `Authentication-Results` fields the AI pre-checks read for SPF / DKIM / DMARC. Set it only when a server you control, in front of the proxy, verifies mail and writes that header; any other is ignored, since senders can forge it |
| `AI_GATEWAY_API_KEY` | `SMTP_POLICY_API_KEY` | Tenant key sent to the gateway as `X-API-Key`. The gateway accepts only the tenant's own key, never the operator or policy-reader key |
| `INTERNAL_CA_FILE` | — | PEM file with the internal CA; trusted in addition to the system CAs by every outgoing TLS connection. Also read by management-api and quarantine-service |
| `SMTP_QUARANTINE_API_URL` | — | quarantine-service ingest URL |
| `SMTP_QUARANTINE_API_KEY` | — | API key for quarantine-service |
| `SMTP_WEBHOOK_ALLOW_PRIVATE_ADDRESSES` | `false` | Dev only: let policy webhooks call loopback, private and other internal addresses (see [Webhooks](policy.md#scanning-quarantine-and-webhook-settings)) |
| `SMTP_QUARANTINE_ALLOW_LOCAL` | `false` | Dev only: with a policy but no `SMTP_QUARANTINE_API_URL`, use the local-disk store instead of refusing to start |
| `CUSTOMER_ID` | `local-dev` | Customer identifier |

Per-tenant settings that live in the policy (scanning, relays, domains, size limits, webhooks, quarantine retention) are in the [policy reference](policy.md). Where a policy value and an env var overlap, the policy can only tighten the operator's value.

## management-api

All settings, with defaults, are in [`management-api/src/main/resources/application.yml`](../../management-api/src/main/resources/application.yml). `MANAGEMENT_API_KEY` is required: it has no default, and the service refuses to start without it. Documented by feature:

| Settings | Where |
|---|---|
| `MANAGEMENT_API_KEY`, `MANAGEMENT_POLICY_READER_KEY` | [API keys](management-api.md#api-keys) |
| `PORTAL_OIDC_*` | [Portal logins (OIDC)](management-api.md#portal-logins-oidc) |
| `PORTAL_CORS_ALLOWED_ORIGINS`, `WEBHOOK_TEST_*`, `RELAY_CHECK_*`, `QUARANTINE_ADMIN_URL`, `QUARANTINE_API_KEY`, `QUARANTINE_PASS_THROUGH_TIMEOUT` | [Browser-facing API](management-api.md#browser-facing-api-portal) |
| `SENDER_HISTORY_WARMUP_DAYS`, `SENDER_HISTORY_RETENTION_DAYS`, `SENDER_HISTORY_PURGE_INTERVAL_HOURS` | [Sender history](management-api.md#sender-history) |
| `POLICY_SYNC_*` | [Portal visibility](management-api.md#portal-visibility-audit-log-applied-policy-tenant-list) |
| `PROVISIONING_*`, `MANAGEMENT_PROVISIONER_KEY` | [Automated provisioning](management-api.md#automated-provisioning) |

## quarantine-service

All settings, with defaults, are in [`quarantine-service/src/main/resources/application.yml`](../../quarantine-service/src/main/resources/application.yml). `QUARANTINE_API_KEY` is required: it has no default, and the service refuses to start without it. `QUARANTINE_RELAY_*`, `QUARANTINE_OUTBOUND_RELAY_*`, `QUARANTINE_POLICY_API_URL` and `QUARANTINE_POLICY_API_KEY` decide where released mail goes; see [Relay routing](policy.md#relay-routing). `QUARANTINE_RELAY_CLIENT_CERT_PATH` and `QUARANTINE_RELAY_CLIENT_KEY_PATH` give releases the proxy's relay client certificate. `QUARANTINE_BULK_MAX_PER_MINUTE` (default `10`, `0` = off) limits bulk release/delete calls per tenant; see [Quarantine API](quarantine-api.md).

## ai-gateway

All settings are operator-only; see [AI gateway configuration](ai-gateway.md#configuration). `AI_KEY_CHECK_URL` is required. Provider keys (`AI_ANTHROPIC_API_KEY`, `AI_GEMINI_API_KEY`, `AI_OPENAI_API_KEY`) live only here.

## Deployment settings

- Lean: [`lean.env`](../guides/deploy-lean.md#configuration-reference-leanenv).
- EKS / Helm: [key chart values](../guides/deploy-eks.md#key-values) and [`helm/smtp-proxy/values.yaml`](../../helm/smtp-proxy/values.yaml).
