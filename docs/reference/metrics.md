# Metrics and health

The proxy exposes Prometheus metrics at `:8080/actuator/prometheus` (alias `/metrics`; port set by `SMTP_METRICS_PORT`). Health checks are at `/healthz` and `/actuator/health`; both return 503 while a policy source is configured but no valid policy is loaded.

Every metric carries a `customer` label. `direction` is `inbound` (port 25) or `outbound` (submission port).

| Metric | Labels | Description |
|---|---|---|
| `smtp_messages_received_total` | `customer`, `direction`, `tls_kex_class` | Messages received (after DATA). `tls_kex_class` says how the arriving connection's key exchange was protected: `pqc` (hybrid ML-KEM, e.g. X25519MLKEM768), `classical` (ECDHE only, or the group couldn't be read) or `none` (plain text) |
| `smtp_relay_messages_total` | `customer`, `direction`, `tls_kex_class` | Messages delivered to the upstream MTA, by the relay hop's key exchange (same values) |
| `smtp_messages_accepted_total` | `customer`, `direction` | Messages relayed upstream (no rule matched, or ALLOW / TAG_AND_FORWARD / WEBHOOK_ALERT) |
| `smtp_messages_rejected_total` | `customer`, `direction` | Messages rejected by a REJECT rule |
| `smtp_messages_quarantined_total` | `customer`, `direction` | Messages quarantined by a QUARANTINE rule |
| `smtp_messages_deferred_total` | `customer`, `direction`, `reason` | Messages deferred with 451. `reason` is `policy_unavailable` (no valid policy loaded) or `scan_failed` (an enabled engine errored or timed out; see [When a scanner is down](policy.md#scanning-quarantine-and-webhook-settings)). Alert on a sustained `scan_failed` rate |
| `smtp_auth_attempts_total` | `customer`, `result` | SMTP AUTH attempts on the submission port. `result` is `ok`, `invalid`, `locked` (address locked out, no password check run), `busy` (too many checks running) or `unavailable` (users not loaded yet). A rising `invalid` or `locked` count means password guessing |
| `smtp_policy_loaded` | `customer` | 1 when a valid policy is loaded, 0 while mail is being deferred (alert on 0). Present only when a policy source is set |
| `smtp_scan_duration_seconds` | `customer`, `engine` | Per-engine scan latency histogram (`_bucket`, `_count`, `_sum`, `_max`). Engines the policy disables are not run and record nothing |

## TLS key exchange (post-quantum readiness)

Every TLS handshake is also logged at INFO, inbound as `TLS inbound from <peer> TLSv1.3/<cipher>/<group> kex=pqc|classical`, and the relay hop at the end of the `Relayed message …` line (`tls=… kex=…`). The group is read from the TLS 1.3 ServerHello's `key_share`, because JSSE has no API for it. For TLS 1.2 it shows `unknown-group` and counts as `classical`. A share of `pqc` on `smtp_messages_received_total{direction="inbound"}` is how much inbound mail is safe against harvest-now-decrypt-later on the sender → proxy hop. See [Post-quantum TLS](../security.md#post-quantum-tls).
