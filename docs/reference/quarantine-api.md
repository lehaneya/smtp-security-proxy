# Quarantine API

On quarantine-service, all endpoints require the quarantine key in `X-API-Key`. The management API serves the same paths (all but ingest) for operators and the tenant's own portal users; see [Through the management API](#through-the-management-api).

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/quarantine/{customerId}` | Ingest message (called by smtp-proxy) |
| `GET` | `/api/v1/quarantine/{customerId}` | List messages, paged (see below) |
| `GET` | `/api/v1/quarantine/{customerId}/{id}` | Get single message metadata |
| `GET` | `/api/v1/quarantine/{customerId}/{id}/headers` | The message's header fields, never its body: `{id, headers: [{name, value}], truncated}`. `410` once deleted |
| `POST` | `/api/v1/quarantine/{customerId}/{id}/release` | Re-inject via the tenant policy's relay (`503` and stays HELD if the policy can't be read). The message is claimed (HELD → RELEASED) before relaying, so concurrent releases deliver it once; the others get `409`. A failed relay (`502`) puts it back to HELD |
| `DELETE` | `/api/v1/quarantine/{customerId}/{id}` | Delete from S3 + mark DELETED |
| `POST` | `/api/v1/quarantine/{customerId}/release` | Bulk release: `{"ids": [...]}`, at most 100; one result per id |
| `POST` | `/api/v1/quarantine/{customerId}/delete` | Bulk delete, same body and result shape |

**Arrival TLS.** Each message carries how it arrived: `tlsProtocol`, `tlsCipherSuite`, `tlsNamedGroup` (all `null` for plain text and for messages stored before Phase 12c) and `tlsKexClass` (`pqc`, `classical` or `none`).

**AI findings.** Each message carries `aiFindings`: `[{category, confidence, severity, reason}]` from the [AI inspection](policy.md#ai-inspection) (Phase 10g), empty when there were none. The reason names the requested action and the claimed identity and never quotes the message. The portal shows them and, for `BEC_*` categories, warns before release to check with the requester out of band.

**Paging.** Every list in both services, the management API's included, uses one contract:

- Request: `?page=0&size=25&sort=field,dir`, plus the endpoint's filters. `size` defaults to 25 and is capped at 100.
- Response: `{"content": [...], "page": {"size", "number", "totalElements", "totalPages"}}`.
- Each endpoint has a sort allow-list; any other field is a `400` (`application/problem+json`). Sorts always end with the id as a tie-breaker, so pages never repeat or skip rows.

The quarantine list sorts by `receivedAt desc` by default. It can sort by `receivedAt`, `expiresAt`, `sender`, `sizeBytes` and `matchedRule`. Its filters are combined with AND:

| Filter | Matches |
|---|---|
| `status` | `HELD` (default), `RELEASED` or `DELETED` |
| `from`, `to` | `receivedAt` ≥ `from` and < `to` (ISO-8601 instants) |
| `sender`, `recipient`, `q` | case-insensitive substring of the sender, any recipient, or the subject |
| `rule` | exact matched rule name |
| `direction` | `INBOUND` (includes messages stored before direction was recorded), `OUTBOUND`, or `ANY` |

Bulk results look like `{"results": [{"id", "result", "status", "message"}]}`. `result` is `RELEASED`/`DELETED`, `NOT_FOUND`, `NOT_HELD`, `POLICY_UNAVAILABLE`, `RELAY_FAILED` or `ERROR`. `status` is what the single-message endpoint would have answered. A repeated id is acted on once, and one failure doesn't stop the rest.

**Bulk rate limit.** Each tenant may make `QUARANTINE_BULK_MAX_PER_MINUTE` bulk calls a minute (default `10`, so up to 1,000 messages), release and delete together. The budget refills evenly over the minute. A call over it gets `429 application/problem+json` with `Retry-After` (seconds), and nothing is acted on; a call refused with 400 doesn't use the budget. Counts are kept per pod. `0` turns the limit off.

**Headers.** Only the first 64 KiB of the stored message is read (a ranged S3 GET), and at most 500 fields are returned. Folded lines are unfolded, repeated fields such as `Received` keep their order, and values are returned as written: encoded words (`=?UTF-8?B?…?=`) are not decoded. `truncated` is true when the header section was longer than that.

## Through the management API

The portal calls quarantine through management-api (Phase 9d), so a browser never holds the quarantine key and the same logins and tenant rules apply as for policies:

- Operators (key or login) may use any tenant; a customer user only its own (`403` otherwise, before anything is forwarded). Tenant keys are refused: proxies ingest directly.
- management-api adds the quarantine key and forwards to `QUARANTINE_ADMIN_URL`. The query string (`page`, `size`, `sort`, filters) is passed on unchanged, and quarantine-service's status, body, `Content-Type` and `Retry-After` come back as they are, so paging, errors and bulk results are exactly as described above. Every answer is `Cache-Control: no-store`.
- Its own answers: `404` for an unknown customer, `400` for an id that isn't a UUID, `413` for a bulk body over 64 KiB, `502` if quarantine-service is unreachable or refuses the management API's key, `504` after `QUARANTINE_PASS_THROUGH_TIMEOUT` (default `PT2M`), and `503` when `QUARANTINE_ADMIN_URL` isn't set.
- Releases and deletes are logged with the actor (`user:<name>`, `operator:<name>`). Those quarantine-service carried out are also recorded in the tenant's audit log (`GET /api/v1/customers/{customerId}/audit`; see [Portal visibility](management-api.md#portal-visibility-audit-log-applied-policy-tenant-list)).

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://api.example.com/api/v1/quarantine/acme?status=HELD&sort=receivedAt,desc&size=50" | jq '.page'
```
