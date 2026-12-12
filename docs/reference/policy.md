# Policy reference

A tenant's policy is a YAML (or JSON) document stored in the management API and polled by that tenant's proxy. This page covers every field. For how policies reach the proxy, see [Architecture](../architecture.md#per-customer-config-delivery).

## Example

```yaml
customerId: acme-corp
version: 1
updatedAt: "2026-01-01T00:00:00Z"

scanning:
  clamav:
    enabled: true
    timeout: PT10S
  presidio:
    enabled: true
    entities: [CREDIT_CARD, US_SSN, EMAIL_ADDRESS]
    confidenceThreshold: 0.6
    timeout: PT10S
  tika:
    enabled: true
    maxAttachmentBytes: 10485760   # 10 MB
    blockedMimeTypes:              # replaces the built-in list; [] uses the built-in list
      - application/x-msdownload  # .exe
      - application/x-sh          # .sh

rules:
  - name: block-attachment-types
    condition: BLOCKED_MIME_TYPE
    action: REJECT
    rejectCode: 550
    rejectMessage: "Attachment type not allowed"

  - name: hold-oversize-or-unscannable
    condition: SUSPICIOUS_CONTENT   # attachment over maxAttachmentBytes, or a scanner error
    action: QUARANTINE

  - name: block-malware
    condition: MALWARE_FOUND
    action: REJECT
    rejectCode: 550
    rejectMessage: "Malware detected — message rejected"

  - name: block-outbound-sensitive-data
    direction: OUTBOUND             # only mail sent by the customer (submission port)
    condition: PII_DETECTED
    entities: [CREDIT_CARD, US_SSN]
    action: REJECT
    rejectCode: 550
    rejectMessage: "Outbound message contains sensitive data"

  - name: quarantine-inbound-pii
    direction: INBOUND              # only mail arriving from the internet (port 25)
    condition: PII_DETECTED
    entities: [CREDIT_CARD, US_SSN]
    action: QUARANTINE

  - name: tag-email-addresses       # no direction = ANY (both directions)
    condition: PII_DETECTED
    entities: [EMAIL_ADDRESS]
    action: TAG_AND_FORWARD
    headerTag: "X-Smtp-Proxy-PII: EMAIL_ADDRESS"

relay:                            # inbound: the customer's MTA (optional; else SMTP_RELAY_*)
  upstreamHost: mta.acme.com
  upstreamPort: 25                # optional, default 25
  useTls: true                    # STARTTLS when offered, certificate verified
  requireStartTls: true           # STARTTLS mandatory, certificate verified

outboundRelay:                    # outbound: the smarthost (optional; else SMTP_OUTBOUND_RELAY_*)
  upstreamHost: smtp.relay.example.net
  upstreamPort: 587
  requireStartTls: true

quarantine:
  retentionDays: 90               # optional; 0 or omitted = quarantine-service default (30)
  adminNotificationEmail: security@acme.com   # optional; emailed on every QUARANTINE

domains:                          # optional; omitted or [] = accept any
  inbound: [acme.com, "*.acme.com"]   # RCPT TO accepted on port 25; others get 550 5.7.1
  outbound: [acme.com]            # MAIL FROM allowed on submission; <> (bounces) always allowed

limits:
  maxMessageBytes: 10485760       # optional; can only lower SMTP_MAX_MESSAGE_BYTES

tls:                              # optional; see "Inbound TLS" below
  requireInbound: false           # true = refuse plain-text mail on port 25 (530 5.7.0)

webhook:                          # optional; used by rules with webhookAlert / WEBHOOK_ALERT
  url: https://hooks.acme.com/smtp-proxy      # a rule's webhookUrl overrides it
  secret: <random string>         # optional; signs every payload (HMAC-SHA256)
```

The lists in a policy (`rules`, `scanning.presidio.entities`, `scanning.tika.blockedMimeTypes`, the `scanning.ai` lists, a rule's `categories`) are optional. Leaving one out is the same as `[]`.

## Scanning, quarantine and webhook settings

**Presidio filter.** A non-empty `presidio.entities` is sent to the analyzer as its `entities` filter, and a positive `confidenceThreshold` as `score_threshold`. The proxy applies the same filter to the response, including its local US_SSN check, so entity types the policy didn't list and scores below the threshold never reach the rules. Leave `entities` empty and the threshold at `0` to get everything Presidio finds. The portal offers the entity types the English analyzer supports as a searchable list (`portal/src/policy/catalogs.ts`), and still accepts other names typed in.

**Engine timeouts.** `scanning.<engine>.timeout` (ISO-8601, e.g. `PT10S`) sets how long that engine may run before it counts as failed, and the message is deferred (see below). It can only shorten the operator's `SCAN_ENGINE_TIMEOUT_SECONDS`, never extend it, so a customer setting can't hold SMTP sessions open longer than the operator allows. Unset or `PT0S` uses the global value. Tika has no timeout setting. The portal edits these in seconds and stores them as `PT<n>S`.

**When a scanner is down** (fail-closed). An enabled engine that errors, times out or answers an HTTP error marks the message as not fully scanned. No rule matches that, not even `SUSPICIOUS_CONTENT`:
- If another engine's finding makes a rule `REJECT` or `QUARANTINE` the message, that still applies. Malware found by ClamAV is rejected even while Presidio is down.
- Otherwise the message is deferred with `451 4.7.0 Message could not be scanned, try again later`. Nothing is relayed, tagged or quarantined, and no webhook fires. The sender's MTA retries, and the message goes through once the engine is back.

  An error that repeats on every attempt (say, a message clamd always refuses) keeps the message deferred until the sender gives up and bounces it, usually after a few days.

Deferrals show up as `smtp_messages_deferred_total{reason="scan_failed"}` and a `Deferring message … not fully scanned` WARN log line naming the engine. To let mail through without an engine, disable that engine in `scanning`. Pinned by `ScanFailModeIntegrationTest`.

`SUSPICIOUS_CONTENT` matches only content an engine looked at and couldn't clear: Tika's too-many-MIME-parts and `maxAttachmentBytes` findings. Policies written before this change that had a `scanner-unavailable` `SUSPICIOUS_CONTENT` rule keep working, but that rule now only sees those findings.

**Quarantine retention.** `retentionDays` (1–3650) sets when the quarantine service expires each held message (`expires_at = received + retentionDays`). `0` or omitted uses the service's `quarantine.retention.days`.

**Quarantine notices.** When `adminNotificationEmail` is set, each quarantined message triggers a short plain-text email to that address with the sender, recipients, matched rule, quarantine id and scan verdicts. The quarantined content itself is never included. The notice is sent through the tenant's inbound relay (policy `relay`, else `SMTP_RELAY_*`) from `SMTP_NOTIFICATION_FROM`, after the SMTP reply, and a failed send is only logged. There is no batching, so a burst of quarantined mail means a burst of notices.

**Webhooks.** A rule fires a webhook when it has `webhookAlert: true` or action `WEBHOOK_ALERT`. It posts to the rule's `webhookUrl` if set, otherwise to `webhook.url`. With `webhook.secret` set, each request carries:

```
X-SmtpProxy-Timestamp: 1764756000
X-SmtpProxy-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + raw body)>
```

To verify, recompute the HMAC over the raw request body, compare in constant time, and reject timestamps more than about five minutes old. Delivery is best-effort with no retries and no redirects. A URL whose host resolves to a loopback, private, link-local (cloud metadata), CGNAT or other internal address is not called, checked on the address the request connects to; the proxy logs a warning instead. `SMTP_WEBHOOK_ALLOW_PRIVATE_ADDRESSES=true` on the proxy lifts this, for development only. The secret is kept out of the proxy's logs, but anyone who can read the tenant's policy through the management API can read it. To check a receiver, `POST /api/v1/policies/{customerId}/webhook/test` sends a signed sample with `"test": true` to the saved `webhook.url` and reports the status code (see [Browser-facing API](management-api.md#browser-facing-api-portal)).

**Accepted domains.** With `domains.inbound` set, port 25 answers `550 5.7.1` to any `RCPT TO` outside the list, so the proxy can't be used to send mail for other domains to the customer's MTA. With `domains.outbound` set, the submission port answers `550 5.7.1` to a `MAIL FROM` whose domain isn't listed; the null sender `<>` used by bounces is always allowed. Matching ignores case. `*.acme.com` matches any subdomain but not `acme.com` itself, so list both if you need both. Leave a list out, or empty, to accept anything, which is the old behaviour. **Set `domains.inbound` for every production tenant.**

**Message size.** `limits.maxMessageBytes` lowers the size limit for this tenant. It can't raise it past the operator's `SMTP_MAX_MESSAGE_BYTES`. The effective limit is advertised in EHLO (`SIZE`). A `MAIL FROM … SIZE=` over it is refused immediately, and a message that grows past it during DATA is discarded and answered with `552 5.3.4`.

A policy with a negative or too-large `retentionDays`, an `adminNotificationEmail` that isn't a plain `local@domain` address, or a non-`http(s)` webhook URL fails to load: the management API rejects it with 400 and the proxy keeps its last good policy.

## Attachment checks (Tika)

Tika walks every MIME part, including messages forwarded as attachments, and decodes base64 and quoted-printable first. A part is blocked when any one of these matches `blockedMimeTypes`, or is a subtype or alias of an entry:

- the type detected from its content,
- its declared `Content-Type`,
- the type implied by its filename alone, so `invoice.pdf.exe` is caught.

Types come from Tika's registry plus `scan-pipeline/src/main/resources/custom-mimetypes.xml`, which adds what Tika 3.1 lacks: `application/x-powershell` (`.ps1`, `.psm1`, `.psd1`), `application/x-mach-binary` as an alias of `application/x-mach-o` with every Mach-O subtype under it, and `application/x-java-applet` as an alias of `application/java-vm` (`.class`). An entry Tika doesn't know at all matches only a declared `Content-Type`; add it to that file so it also matches by content or filename.

What Tika returns:

- A blocked part gives a `BlockedMimeType` result, which `BLOCKED_MIME_TYPE` rules match.
- An attachment larger than `maxAttachmentBytes` (decoded size; `0` = no limit) gives `SuspiciousContent`, which `SUSPICIOUS_CONTENT` rules match. So does a message with more than 1,000 parts.
- The message's own text and HTML body doesn't count toward the size limit.
- A non-empty `blockedMimeTypes` replaces the built-in list in `TikaScanEngine.DEFAULT_BLOCKED_MIME_TYPES`. An empty list (`[]`), or no policy at all, uses the built-in list. To block no types, set `tika.enabled: false`. The portal shows the built-in list in the ⓘ popover next to "Blocked attachment types"; a test keeps its copy in step with the Java list.
- Files inside archives such as `.zip` aren't opened.

## AI inspection

`scanning.ai` sends mail to the shared [ai-gateway](ai-gateway.md), which asks an LLM which of the enabled risk categories a message shows. Inbound, it looks for business email compromise (BEC: impersonated executives or vendors asking for payments, bank-detail changes, gift cards or W-2s), phishing and social engineering: mail with no malicious links or payloads, which ClamAV and the pattern rules can't see. Outbound, it looks for an account takeover sending payment changes, for leaks (source code, financial data, proprietary terms) and for brand problems: tone, off-brand wording, unapproved prices and claims the company can't back. Each checked message costs LLM tokens, so the section is **off unless `enabled: true`**.

```yaml
scanning:
  ai:
    enabled: true
    timeout: PT8S                 # optional; default 8 s, capped by SCAN_ENGINE_TIMEOUT_SECONDS
    failMode: OPEN                # OPEN (default) or CLOSED; see below
    maxInputTokens: 4000          # optional; can only lower the gateway's AI_MAX_INPUT_TOKENS
    checks:                       # a direction with no checks is never sent
      inbound: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST]
      outbound: [BEC_ACCOUNT_TAKEOVER]
    bec:
      vips:                       # people worth impersonating, and the addresses they really use
        - { name: "Dana Ruiz", title: "CEO", addresses: ["dana.ruiz@acme.com"] }
      knownVendors: ["acme-supplies.com", "payroll-co.com"]
      financeContacts: ["ap@acme.com"]   # who may legitimately ask for payment changes
    senderHistory: true           # optional, off by default: remember correspondents (see below)
    # Outbound context (10c): what leak, brand, pricing and claim checks judge against
    proprietaryTerms: ["Project Falcon", "falcon-core"]
    forbiddenPhrases: ["guaranteed returns", "risk-free"]
    brandVoice: "Friendly, plain English, no hype, no exclamation marks."
    facts: ["Support hours are 9-5 ET, Mon-Fri", "SLA is 99.9% monthly uptime"]
    approvedPricing: ["Pro plan $49/user/month", "Max discount 15% on annual"]

rules:
  - name: ai-bec-high
    direction: INBOUND
    condition: AI_FINDING
    categories: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST]
    minConfidence: 0.8
    action: QUARANTINE
    webhookAlert: true
  - name: ai-bec-medium
    direction: INBOUND
    condition: AI_FINDING
    categories: [BEC_PAYMENT_FRAUD, BEC_IMPERSONATION, BEC_DATA_REQUEST]
    minConfidence: 0.5
    action: TAG_AND_FORWARD
    headerTag: "X-SmtpProxy-AI-Warning: possible BEC - verify by phone"
  - name: ai-bec-takeover          # the sender may be the attacker: hold it, alert, tell nobody
    direction: OUTBOUND
    condition: AI_FINDING
    categories: [BEC_ACCOUNT_TAKEOVER]
    minConfidence: 0.7
    action: QUARANTINE
    webhookAlert: true
```

These are the recommended default rules for BEC. Put them after the malware and attachment rules: the first match wins. For the other categories, a reasonable start:

```yaml
  - { name: ai-leak, direction: OUTBOUND, condition: AI_FINDING, minConfidence: 0.7, action: QUARANTINE,
      notifySender: GENERIC, webhookAlert: true,
      categories: [SOURCE_CODE_LEAK, FINANCIAL_DATA_LEAK, PROPRIETARY_LEAK] }
  - { name: ai-pricing-claims, direction: OUTBOUND, condition: AI_FINDING, minConfidence: 0.7,
      action: QUARANTINE, notifySender: REASON, categories: [UNAPPROVED_PRICING, UNSUPPORTED_CLAIM] }
  - { name: ai-tone-brand, direction: OUTBOUND, condition: AI_FINDING, action: TAG_AND_FORWARD,
      headerTag: "X-SmtpProxy-AI-Brand: review", categories: [TONE, OFF_BRAND] }   # monitor first
  - { name: ai-phishing-high, direction: INBOUND, condition: AI_FINDING, minConfidence: 0.8,
      action: QUARANTINE, categories: [PHISHING, SOCIAL_ENGINEERING] }
  - { name: ai-phishing-medium, direction: INBOUND, condition: AI_FINDING, minConfidence: 0.5,
      action: TAG_AND_FORWARD, headerTag: "X-SmtpProxy-AI-Warning: possible phishing",
      categories: [PHISHING, SOCIAL_ENGINEERING] }
```

Tone and brand findings start as tags: a false positive there would block real business mail. Once tuned, `action: REJECT` with `notifySender: REASON` lets senders fix and resend without adding to the admin queue.

**Categories.** Each belongs to one direction, and `checks.inbound` / `checks.outbound` may only list their own; a wrong one fails the policy load.

| Category | Direction | Flags |
|---|---|---|
| `BEC_PAYMENT_FRAUD` | inbound | invoice or bank-detail change, wire or ACH request |
| `BEC_IMPERSONATION` | inbound | executive, colleague or vendor impersonation, gift cards |
| `BEC_DATA_REQUEST` | inbound | W-2, payroll, credential or contact-list requests |
| `PHISHING` | inbound | links or files leading to fake sign-in pages or credential entry |
| `SOCIAL_ENGINEERING` | inbound | urgency, authority, fear, secrecy or reward used to bypass process, when nothing more specific fits |
| `BEC_ACCOUNT_TAKEOVER` | outbound | the tenant's own mailbox sending bank-detail changes or urgent payment requests out of character |
| `SOURCE_CODE_LEAK` | outbound | substantial source code, configuration with secrets, keys or credentials |
| `FINANCIAL_DATA_LEAK` | outbound | non-public financials, forecasts, bank statements, payroll |
| `PROPRIETARY_LEAK` | outbound | `proprietaryTerms`, internal project names or confidential plans without a business reason |
| `TONE` | outbound | hostile, abusive, discriminatory or grossly unprofessional language |
| `OFF_BRAND` | outbound | wording that contradicts `brandVoice` (hype, robotic machine-generated text) |
| `UNAPPROVED_PRICING` | outbound | a concrete price, discount or term not in, or contradicting, `approvedPricing` |
| `UNSUPPORTED_CLAIM` | outbound | a concrete promise (SLA, hours, feature, date, certification) that contradicts or is missing from `facts` |

Pricing and claims are judged only against what `approvedPricing` and `facts` say: concrete prices, discounts, SLAs, dates, features and guarantees. Without those lists, or without `brandVoice` for `OFF_BRAND`, the model has nothing to judge against and reports nothing.

**`AI_FINDING` rules** match a finding whose category is in the rule's `categories` (any category when omitted) with confidence at or above `minConfidence` (any reported finding when omitted; the gateway reports nothing below 0.5). `categories` and `minConfidence` are only allowed on `AI_FINDING` rules, and a category must fit the rule's `direction`. Each finding has a `reason` that names the requested action and the claimed identity, never quoting the message; it appears in the admin's quarantine notice, the webhook payload (`"verdict": "ai"`, `findings[]`) and the portal.

**Deterministic pre-checks.** Before the call the proxy computes header and keyword signals and sends them to the model as `features`. They are evidence, not a verdict:

| Feature | When |
|---|---|
| `vipDisplayNameSpoof` | inbound: the From display name is a VIP's (case, accents and "Last, First" order ignored) but the address isn't on their list; says whether the sender is `external` when `domains` is set |
| `externalSender` | inbound: the From domain isn't one of the tenant's `domains` (only when `domains` is set) |
| `lookalikeDomain` | inbound: the From or Reply-To domain is one or two edits from a `knownVendors` or `domains.inbound` entry, maps to it after confusable letters (`rn`→`m`, `1`→`l`, Cyrillic look-alikes, punycode), or starts with it (`acme.com.billing.net`) |
| `replyToDiffers`, `replyToFreeMail`, `fromFreeMail` | inbound: Reply-To isn't the From address, or a free-mail domain is involved |
| `paymentKeywords` | `IBAN`, `ACCOUNT_OR_ROUTING_NUMBER`, `BANK_DETAILS_CHANGE`, `GIFT_CARD`, `WIRE_TRANSFER`, `PAYROLL_OR_TAX_FORMS` found in the subject or body |
| `knownVendorSender` | inbound: the From domain is a `knownVendors` entry or its subdomain (evidence against impersonation) |
| `bulkMail` | inbound: `List-Unsubscribe`, `List-Id` or `Precedence: bulk` / `list` |
| `senderIsFinanceContact` | the tenant's own sender is (or isn't) in `financeContacts`; left out for external senders |
| `proprietaryTermsFound`, `forbiddenPhrasesFound` | outbound: which `proprietaryTerms` / `forbiddenPhrases` appear in the subject or body, as whole words, case and accents ignored; reported as written in the policy |
| `authResults` | inbound: `spf`, `dkim`, `dmarc` from the topmost `Authentication-Results` field written by a server in the operator's `AI_TRUSTED_AUTHSERV_IDS`. Anyone can put that header in a message, so others are ignored; with no trusted server (the proxy as MX, nothing in front) the feature is left out. A passing DKIM signature wins over a failing one |

Features only carry booleans, keyword classes, results, and names, phrases or domains from the tenant's own settings or the headers; never body text. The golden-set samples carry exactly these features (`GoldenSetFeaturesTest` checks).

**Sender history** (`senderHistory: true`, off by default; needs the policy to come from the management API). The management API keeps, in the tenant's own schema, who the tenant has exchanged *delivered* mail with, and asks it before each inbound AI call:

| Feature | When |
|---|---|
| `firstContactWithRecipients` | inbound: `true` when the From address has never exchanged delivered mail with any of the recipients, `false` when it has |
| `senderDomainFirstSeen` | inbound: the From domain has (`false`) or hasn't (`true`) appeared in the tenant's delivered mail; never for free-mail domains |
| `replyToDomainFirstSeen` | inbound, when Reply-To is on another domain (not free mail, not the tenant's): the same for that domain |
| `vendorPaymentDetails` | inbound from a `knownVendors` domain, or a lookalike of one, carrying payment details: `{vendor, status}`, `CHANGED` when one of them is not among those this vendor sent before, `KNOWN` when all are; left out when the vendor has none on record |

- **What counts as known.** Only mail the proxy delivered (allowed or tagged) with no AI finding is recorded: inbound, the From address with each of the tenant's recipients, its domain, the Reply-To domain, and a known vendor's payment details; outbound, the tenant's sender with each external recipient, and their domains. Quarantined, rejected and deferred mail is never recorded, so an attacker's first attempt doesn't make the second look familiar. Outbound mail is recorded even with no outbound checks (no model call is made for it). Mail released from quarantine is not recorded.
- **Payment details** are kept as a fingerprint: the kind, the IBAN's country and the last four characters (`IBAN:GB:5432`, `ACCT:6789`, `ROUTING:0021`, `SORT:3456`). IBANs must pass their checksum. Full numbers never leave the proxy for the history, and the API refuses them.
- **Warm-up.** For the first 14 days after the first record (`SENDER_HISTORY_WARMUP_DAYS`) the history is learning: "seen before" is still reported, but "never seen" is left out, since everyone is new at first.
- **Retention and erasure.** Entries not seen for 400 days (`SENDER_HISTORY_RETENTION_DAYS`) are purged daily. Turning the setting off stops lookups and recording but keeps what was stored; to erase it, `DELETE /api/v1/customers/{id}/sender-history` ([management API](management-api.md#sender-history)). It is removed with the customer.
- **Failures.** The lookup gets at most a quarter of the AI timeout (200 ms to 1 s). If it fails, the message is inspected without history features; recording is best-effort.

**What is sent.** The proxy sends a reduced message: the `Subject`, `From`, `Reply-To`, `To`, `Cc` and `Date` headers and the first text body (plain, else HTML), at most 200,000 characters. Attachments and forwarded messages never leave the proxy. The gateway then minimises it again (text only, token cap, PII redaction; see [data minimisation](ai-gateway.md#what-reaches-the-provider-data-minimisation)). The proxy authenticates with the tenant's own key.

**When the gateway fails** (down, error, timeout, no provider key, or the tenant's [AI budget](ai-gateway.md#budgets-and-metering) used up or not included):
- `failMode: OPEN` (default): the message goes on as if the AI check had found nothing, with `X-SmtpProxy-AI: unscanned` added on delivery. The other engines' results still apply. There is one exception: a `vipDisplayNameSpoof` from the pre-checks still gives a `BEC_IMPERSONATION` finding at confidence 0.6, so the default rules tag it rather than let it pass unmarked. The pre-check alone never quarantines.
- `failMode: CLOSED`: the message counts as `SUSPICIOUS_CONTENT`, so the policy's `SUSPICIOUS_CONTENT` rule for that direction decides (usually quarantine). Without such a rule the message is deferred with `451 4.7.0` and the sender retries later, as when ClamAV is down (unless another rule already rejects or quarantines it).

With the default `OPEN`, unlike the other engines, an AI failure never defers mail: the LLM is an extra opinion, and its provider being down shouldn't hold a tenant's mail. Only tenants who choose `CLOSED` trade that for never delivering mail the AI hasn't seen.

**Sender notices** (`notifySender`, any rule, not only AI). What the sender of a held or rejected **outbound** message is told:

| `notifySender` | `QUARANTINE` | `REJECT` |
|---|---|---|
| `NONE` (default) | nothing | the rule's `rejectMessage` (or the default) |
| `GENERIC` | an email: "held for review by your security team", with a reference | as `NONE` |
| `REASON` | the same email plus *why* | `rejectMessage: <why>. Correct it and send again` in the 550 reply |

*Why* is the rule's `senderReason` (one line, at most 200 characters) if set, else a fixed sentence for what matched, such as "it quotes a price, discount or term that is not on the approved price list". It is never the model's own text and never message content. Recommended: `GENERIC` for leaks (telling an insider what was detected teaches them to evade it), `REASON` for pricing and claims (usually honest mistakes in drafted text).

The proxy refuses `notifySender` other than `NONE` on an `INBOUND` rule (never tip off an attacker), on a rule whose action isn't `QUARANTINE` or `REJECT`, and on a rule naming `BEC_ACCOUNT_TAKEOVER` (the sender may be the attacker). It also stays quiet when an `ANY` rule matches inbound mail, when any finding is a `BEC_*` category, and when the sender isn't at one of the tenant's `domains` (no backscatter to outside addresses; with no `domains` set, no notices go out). The notice comes from `SMTP_NOTIFICATION_FROM` through the tenant's inbound relay, like the admin notice, and does not pass back through the proxy.

**Releasing BEC mail.** The admin notice and the portal's release dialog ask the admin to check with the supposed sender by phone, on a number they already have, before releasing. Never use contact details from the message.

**Limits.** The context is sent with every message, so it is capped: 50 VIPs, 200 vendors, 50 finance contacts; at most 100 entries of 300 characters in each of `proprietaryTerms`, `forbiddenPhrases`, `facts` and `approvedPricing`; `brandVoice` at 1,000 characters; and 8,192 characters in total. Over the cap, the policy fails to load.

## Direction-specific rules

Each rule can set `direction`:

- `INBOUND`: mail received on the SMTP port (25), from the internet to the customer.
- `OUTBOUND`: mail received on the submission port (587), from the customer to the internet. Use it for DLP, such as stopping card numbers or SSNs from leaving.
- `ANY`: both directions. This is the default when `direction` is left out.

Rules are still evaluated in order and the first match wins. Rules for the other direction are skipped, so direction-specific rules and `ANY` rules can be mixed in one list. In the example above, a card number is rejected when sent outbound and quarantined when received inbound.

## Relay routing

The policy's `relay` and `outboundRelay` blocks set where each tenant's mail is delivered. The proxy reads them for every message, so a policy refresh changes the upstream with no restart. Both blocks are optional. For each direction the most specific setting wins, and the policy wins over env vars at the same level:

| Direction | Used in this order |
|---|---|
| Inbound | policy `relay` → `SMTP_RELAY_HOST`/`PORT` |
| Outbound | policy `outboundRelay` → `SMTP_OUTBOUND_RELAY_HOST`/`PORT` → policy `relay` → `SMTP_RELAY_HOST`/`PORT` |

An explicit `SMTP_OUTBOUND_RELAY_HOST` is used before the policy's `relay`, so outbound mail isn't sent back to the customer's own MTA just because the policy lists only one relay.

TLS towards the upstream:

| `useTls` | `requireStartTls` | Behaviour |
|---|---|---|
| `false` | `false` | Plain SMTP; STARTTLS is never attempted. |
| `true` | `false` | Opportunistic: STARTTLS when the upstream offers it, otherwise plain text with a warning in the log. Once TLS is up, the certificate must chain to the JVM trust store and match `upstreamHost`, or delivery fails. An attacker who removes STARTTLS from the upstream's EHLO reply still forces plain text; use `requireStartTls` where that matters. |
| any | `true` | Required: delivery fails unless the upstream offers STARTTLS **and** its certificate chains to the JVM trust store and matches `upstreamHost`. |

`allowUnverifiedTls: true` turns the certificate check off for both TLS modes. It is meant only for lab smarthosts with self-signed certificates: TLS without a checked certificate does not stop an active man in the middle, and the proxy logs a warning on every delivery that uses it.

`requirePqcKeyExchange: true` delivers only over TLS with a hybrid post-quantum key exchange (X25519MLKEM768; see [Post-quantum TLS](../security.md#post-quantum-tls)). It implies `requireStartTls`, and the relay offers only TLS 1.3 and only the hybrid groups from `SMTP_TLS_NAMED_GROUPS` (never ML-KEM on its own), so an upstream without them fails the handshake. It can't be combined with `allowUnverifiedTls`: the policy fails to load, because without a checked certificate an active man in the middle runs its own post-quantum exchange. Turn it on only once the upstream is known to support it. The portal's **Check post-quantum TLS** button, next to the switch, calls `POST /api/v1/policies/{customerId}/relay/pqc-check` ([Browser-facing API](management-api.md#browser-facing-api-portal)). While the switch is on and the host hasn't passed a check, the portal shows a warning. For a Microsoft 365 host (`*.outlook.com`, `*.office365.com`) it also explains that Microsoft 365 has no post-quantum key exchange yet, so the switch should stay off. You can also check with `openssl s_client -starttls smtp -groups X25519MLKEM768` and watch `smtp_relay_messages_total{tls_kex_class}`. Without the flag the relay still prefers the hybrid group and falls back to classical.

A failed delivery (connection refused, STARTTLS missing when required, bad certificate, no post-quantum key exchange when required) answers the sender with `451`, so the sender queues and retries. A policy whose relay block has no `upstreamHost` or an out-of-range port fails to load, and the proxy keeps the last good policy.

Env-var relays take their mode from `SMTP_RELAY_TLS_MODE` and `SMTP_OUTBOUND_RELAY_TLS_MODE` (`NONE`, `OPPORTUNISTIC`, `REQUIRED`; default `OPPORTUNISTIC`, verified as above). The local, dev-setup and kind stacks set `NONE`, because Mailpit and MailHog don't offer STARTTLS. The Helm chart's `smtp.relay.tlsMode` sets `SMTP_RELAY_TLS_MODE`.

**Quarantine release uses the same rules.** With `QUARANTINE_POLICY_API_URL` set, quarantine-service reads the tenant's policy from the management API on each release (using the read-only `QUARANTINE_POLICY_API_KEY`) and delivers through the same relay, port and TLS mode live mail would use. `QUARANTINE_RELAY_*` and `QUARANTINE_OUTBOUND_RELAY_*` (including `QUARANTINE_RELAY_TLS_MODE` and `QUARANTINE_OUTBOUND_RELAY_TLS_MODE`) play the part of `SMTP_RELAY_*` and `SMTP_OUTBOUND_RELAY_*`. If the tenant has no policy in the API (404), the release uses those env relays and logs a warning. If the API is unreachable or the policy doesn't parse, the release answers `503` and the message stays `HELD`, so it can be retried; the service never falls back to a host it guessed.

### Client certificate

A relay hop presents a client certificate when the upstream asks for one in the TLS handshake and `SMTP_RELAY_CLIENT_CERT_PATH` / `SMTP_RELAY_CLIENT_KEY_PATH` are set (quarantine-service: `QUARANTINE_RELAY_CLIENT_CERT_PATH` / `_KEY_PATH`, so released mail is attributed the same way). Exchange Online uses it to tie mail to the customer's tenant: an `OnPremises` inbound connector matches the certificate's domain (`TlsSenderCertificateName`), and a `Partner` connector can be restricted to it. That domain must be one of the tenant's accepted domains (Microsoft MC1226222), so each tenant needs its own certificate; see [spike 11a](../guides/spike-11a.md). The certificate is set per process, which is per tenant, and applies to every relay hop, policy-defined or env. It is offered whatever CA names the upstream lists, since providers rarely list ours. An upstream that doesn't ask never sees it. It is not checked against the relay host and does not replace verifying the upstream's own certificate.

### Trace header

The proxy prepends a `Received:` header (RFC 5321 §4.4) to every message when DATA starts, before scanning, so a quarantined copy and its release carry it too:

```
Received: from mail.example.com ([203.0.113.5])
	by mx.proxy.example (smtp-proxy) with ESMTPS (TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768)
	id 3f9c0a1b2d4e6f70 for <user@acme.com>; Tue, 8 Dec 2026 10:15:02 +0000
```

It names the client's HELO and IP address, `SMTP_HOSTNAME`, the protocol (`SMTP`, or `ESMTP` with `S` for TLS and `A` for AUTH, RFC 3848), the inbound TLS, a per-message id (logged at debug with the client address) and the recipient when there is exactly one. Downstream filters (Microsoft 365 Enhanced Filtering, Gmail's inbound gateway) use it to find the original sender's IP behind our hop. The HELO name is reduced to host-name characters, so a client can't inject header lines. On submission (port 587) it shows the authenticated client's IP address, as most MTAs do.

## Inbound TLS

**Rules on how mail arrived.** `condition: TLS_NOT_PQC` matches a message that arrived in plain text or over TLS with a classical key exchange. Use it to tag, alert on or hold such mail:

```yaml
rules:
  - name: flag-classical-transport
    direction: INBOUND
    condition: TLS_NOT_PQC
    action: TAG_AND_FORWARD
    headerTag: "X-PQC-Transport: no"
```

`TLS_NOT_PQC` rules are weighed separately from content rules (malware, PII, MIME type, suspicious content), wherever they sit in the list. The proxy takes the first matching content rule and the first matching `TLS_NOT_PQC` rule, and applies the stricter action: `REJECT`, then `QUARANTINE`, then `TAG_AND_FORWARD`, then `ALLOW` (a `WEBHOOK_ALERT` rule counts as its `secondaryAction`). On a tie the content rule wins. So tagging classical mail never lets malware through, and a lenient content rule, such as tagging PII, never lets classical mail past a stricter `TLS_NOT_PQC` rule. If the losing rule asked for a webhook alert and the winning one didn't, the alert still goes to the losing rule's endpoint. Most senders don't offer a post-quantum key exchange yet, so `REJECT` or `QUARANTINE` here would hold most mail; the `tls_kex_class` metric shows the share first.

`tls.requireInbound: true` refuses inbound mail (port 25) whose sender hasn't issued STARTTLS: MAIL FROM gets `530 5.7.0 Must issue a STARTTLS command first`, so a compliant sender retries with TLS or bounces the message. The submission port is not affected; it already uses implicit TLS. If the proxy runs with `SMTP_TLS_ENABLED=false` the setting still applies and every inbound message is refused, rather than being accepted in plain text against the tenant's policy.

It is off by default. RFC 3207 says a publicly referenced MX must not require TLS of every sender, and some legitimate senders still deliver in plain text. Turn it on only for tenants whose senders are known to support TLS, for example when the proxy's :25 is reached only by Microsoft 365 or Google Workspace connectors.

