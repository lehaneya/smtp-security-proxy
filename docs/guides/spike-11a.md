# Spike 11a: Microsoft 365 and Google Workspace hairpin flows

**Status:** in progress (started 2026-12-08) · Issue #56 · Roadmap: [Phase 11](../roadmap.md#phase-11--microsoft-365-and-google-workspace-integration--top-priority)

This spike runs the four Phase 11 flows end to end on real test tenants, with today's proxy configured by hand. It must answer three questions before 11b–11e are built:
1. **Certificate name.** What name must the per-tenant relay client certificate carry?
2. **Loop break.** How does hairpinned mail avoid being routed back to us, without letting an internal user skip the scan?
3. **Provider IP ranges.** Where do they come from, for the router (11b) and the connector origin (11c)?

Results go in the [results table](#results) below. Decisions go in [architecture.md](../architecture.md) Key Decisions, after which this page moves to `docs/history/`.

## What we already know (pre-reading, 2026-12-08)

**Microsoft 365, tenant attribution** ([MC1226222](https://mc.merill.net/message/MC1226222), Feb 2026; [5.7.64 TenantAttribution](https://learn.microsoft.com/en-us/exchange/troubleshoot/connectors/relay-access-denied-smtp)):
- Mail arriving over an `OnPremises` inbound connector is tied to a tenant in this order:
  1. the domain on the sender's TLS certificate;
  2. the envelope `MAIL FROM` domain;
  3. the `RCPT TO` domain.

  IP address and HELO are not in the list.
- An IP-based `OnPremises` connector on an IP shared with other tenants is called an anti-pattern. A third-party relay "must support a unique certificate for your organization", and the certificate domain "must be an accepted domain of your organization", set in `TlsSenderCertificateName`.
- A connector that works today "may unexpectedly stop working" after internal Microsoft changes such as tenant moves. A mismatch gives `550 5.7.64 TenantAttribution; Relay Access Denied`.
- **Consequence:** our own subdomain (`<id>.connect.<our-domain>`) is not an accepted domain of the customer, so it will not work for the outbound hairpin. The leading option is a subdomain of the customer's domain (for example `smtpproxy.customer.com`), with `_acme-challenge` delegated to us by CNAME for ACME DNS-01. The spike must confirm that a **subdomain** of an accepted domain is enough. The Learn example uses `*.contoso.com`, which suggests it is, but no page says so explicitly.

**Google Workspace, SMTP relay** ([Route outgoing SMTP relay messages through Google](https://knowledge.workspace.google.com/admin/gmail/advanced/route-outgoing-smtp-relay-messages-through-google)):
- Google says not to use SMTP relay for mail that originates from Gmail, and gives such setups only "best effort" support, because they can cause mail loops, quota use and security risk. Security gateways that hairpin are named as the example. **This is a risk to the Google outbound design:** the spike must show whether it works reliably, and what the alternative is if it does not.
- The relay entry can be limited to our IPs, can require TLS, and can allow "only addresses in my domains".

**What today's proxy can and can't do for the spike:**
- Port 25 relays to the policy's `relay` block (`upstreamHost`, port, TLS mode). With no `domains` section it accepts any recipient, so it can stand in for both directions. Hairpinned outbound mail arrives on :25 and is scanned with the **inbound** rules, which is fine for the spike.
- The relay presents a **client certificate** when an upstream asks, from `SMTP_RELAY_CLIENT_CERT_PATH` / `SMTP_RELAY_CLIENT_KEY_PATH` (Helm: `smtp.relay.clientCertSecretName`; PEM chain plus a PKCS#8 key). It was pulled forward from 11d for this spike. Flow C runs twice: C1 with an IP-based connector (smoke test), C2 with the certificate.
- The proxy adds a **`Received:` header** naming the client's IP (pulled forward from 11c), so Enhanced Filtering in flow A and Gmail's inbound gateway in flow B can look past our hop. Record whether they do.

## Before you start (manual steps)

- [ ] **Test domain** you control, with DNS you can edit. Use one subdomain per platform, for example `m365.<test-domain>` and `gw.<test-domain>`, so the MX records don't collide.
- [ ] **Microsoft 365 tenant.** The Developer Program E5 sandbox is no longer given to everyone ([eligibility reports](https://learn.microsoft.com/en-us/answers/questions/5771260/unable-to-set-up-e5-sandbox-you-dont-currently-qua)). If it is refused, use a Microsoft 365 Business Basic trial, or one paid seat for a month; Exchange Online Plan 1 has everything the spike needs. Add `m365.<test-domain>` as an accepted domain.
- [ ] **Google Workspace trial** (14 days, Business Starter) on `gw.<test-domain>`. Start it only when flows B and D are ready to run.
- [ ] **External mailbox** that isn't on either tenant, as the internet sender and recipient.
- [ ] **Lean host** up (see [deploy-lean.md](deploy-lean.md)) with an Elastic IP, a DNS name `mx-spike.<test-domain>` pointing at it, and outbound :25 open.
- [ ] **Relay client certificate** for flow C2 (and the certificate-restricted connector in flow A): for example `smtpproxy.m365.<test-domain>` from Let's Encrypt, with the key converted to PKCS#8 (`openssl pkcs8 -topk8 -nocrypt`). Mount it with `smtp.relay.clientCertSecretName`.
- [ ] **Real certificate on the listener** (`SMTP_TLS_CERT_PATH` / `SMTP_TLS_KEY_PATH`) for `mx-spike.<test-domain>`, for example from Let's Encrypt. The EXO outbound connector checks the smart host's certificate, and Google can require TLS.
- [ ] **Security group:** while an outbound flow (C or D) runs, the proxy has no `domains.inbound` and would relay for anyone. Limit :25 to the provider's ranges (below) and your own test IP during those runs.

Provider ranges, for the security group and for the decision record:
- **Microsoft 365:** the endpoints web service, `https://endpoints.office.com/endpoints/worldwide?clientrequestid=<new GUID>`, the Exchange Online entry for TCP 25 (EOP).
- **Google:** the netblocks behind `_spf.google.com` (`dig +short TXT _spf.google.com`, then each `include:`).

Run one flow at a time: the lean host has a single :25, and each flow needs a different policy `relay`. Send test mail with `swaks`, and keep the full headers of every delivered message. Paste them into the issue, with addresses redacted.

## Flow A: inbound to Microsoft 365

Internet → `mx-spike` :25 → `<tenant>.mail.protection.outlook.com`.

- Policy: `relay: { upstreamHost: <tenant>.mail.protection.outlook.com, upstreamPort: 25, requireStartTls: true }`, `domains.inbound: [m365.<test-domain>]`.
- EXO:
  - a **Partner** inbound connector, restricted first to the lean host's IP, then to the relay certificate (`TlsSenderCertificateName`), and requiring TLS;
  - Enhanced Filtering for Connectors, skip-listing the lean IP.
- MX for `m365.<test-domain>` → `mx-spike.<test-domain>`.
- Test:
  - the external mailbox sends to a tenant user;
  - send the EICAR test file, which must be stopped by us;
  - send direct to `<tenant>.mail.protection.outlook.com` from another IP, which must be refused once the connector restricts senders.
- Record: delivery, `Authentication-Results`, `X-MS-Exchange-Organization-AuthAs`, SCL, whether EXO found the original sender IP.

## Flow B: inbound to Google Workspace

Internet → `mx-spike` :25 → `aspmx.l.google.com`.

- Policy: `relay: { upstreamHost: aspmx.l.google.com, upstreamPort: 25, requireStartTls: true }`, `domains.inbound: [gw.<test-domain>]`.
- Google Admin → Gmail → Spam, Phishing and Malware → **Inbound gateway**:
  - the lean IP;
  - "Reject all mail not from gateway IPs";
  - "Require TLS";
  - "Message is considered spam if the following header regexp matches": `^X-SmtpProxy-Spam: yes`.
- MX for `gw.<test-domain>` → `mx-spike.<test-domain>`.
- Test:
  - a plain message;
  - a message that already carries `X-SmtpProxy-Spam: yes`, which must land in Spam;
  - a message sent direct to `aspmx.l.google.com` from another IP, which must be rejected.
- Record: delivery, Gmail's SPF/DKIM/DMARC verdict for the original sender (does the gateway setting make Gmail look past our IP?), spam placement.

## Flow C: outbound hairpin through Microsoft 365

Tenant user → EXO outbound connector → `mx-spike` :25 → `<tenant>.mail.protection.outlook.com` → EXO delivers to the internet.

- Policy: `relay: { upstreamHost: <tenant>.mail.protection.outlook.com, upstreamPort: 25, requireStartTls: true }`, no `domains.inbound`, :25 limited to EOP ranges.
- EXO:
  - an **outbound connector**: Partner organization, "only when a transport rule redirects", smart host `mx-spike.<test-domain>`, TLS with "issued by a trusted CA" and the host name matched;
  - an **OnPremises inbound connector**: C1 identified by the lean IP; C2 by certificate, `TlsSenderCertificateName` = the 11a certificate name;
  - a **transport rule**: sender inside, recipient outside → route through the outbound connector, **except if the sender IP is the lean IP** (loop break).
- Test:
  1. A tenant user sends to the external mailbox: it must be delivered once, with one pass through us.
  2. Loop check: count our hop in the headers.
  3. **Bypass attempt:** an internal user adds a forged header (any `X-` header a header-based exception would use) and sends again. It must still pass through us. The IP exception can't be forged from a mailbox.
  4. C2: certificate with a subdomain of the accepted domain (`smtpproxy.m365.<test-domain>`); also try a name that is **not** under an accepted domain, and expect `5.7.64`.
  5. Mail from an address on a domain the tenant doesn't own, sent over the same connector, must be refused (attribution).
- Record: delivery, the SPF/DKIM/DMARC seen by the external mailbox (DKIM should be Microsoft's signature), the exact NDR text for each failure.

## Flow D: outbound hairpin through Google Workspace

Workspace user → Gmail routing rule → `mx-spike` :25 → `smtp-relay.gmail.com` → Google delivers to the internet.

- Policy: `relay: { upstreamHost: smtp-relay.gmail.com, upstreamPort: 25, requireStartTls: true }`, no `domains.inbound`, :25 limited to Google ranges.
- Google Admin → Gmail:
  - **Routing**: outbound messages, change route to `mx-spike.<test-domain>`, require TLS, add a custom header `X-SmtpProxy-Tenant-Auth: <random secret>`.
  - **SMTP relay service**: only our IP, "Only addresses in my domains", require TLS.
- Test:
  1. A user sends to the external mailbox: it must be delivered once.
  2. **Loop:** does Google apply the outbound routing rule again to mail coming back through SMTP relay? Watch for a second pass in our logs and in the headers.
  3. If it loops, try routing-rule exceptions in this order: (a) envelope or IP conditions Google offers, if any; (b) a header set by us on relay. For (b), repeat the bypass attempt: a user forging that header must not skip the scan. If only (b) works, note that the token must rotate and be stripped from mail we receive.
  4. Repeat 1 twenty times over a day, given Google's "best effort" warning: look for deferrals, rate limits or quota messages.
- Record: delivery, DKIM on the delivered message (Google's signature or none?), the secret header arriving at our :25, loop behaviour, any Google warning in the Admin console.

## Results

| Flow | Run on | Delivered | Notes / NDR text | Headers saved |
|---|---|---|---|---|
| A inbound M365 | | | | |
| B inbound Google | | | | |
| C1 outbound M365 (IP connector) | | | | |
| C2 outbound M365 (certificate) | | | | |
| D outbound Google | | | | |

## Decisions to record

| Question | Leading option | Confirmed by | Decision |
|---|---|---|---|
| Per-tenant certificate name | subdomain of the customer's accepted domain, `_acme-challenge` CNAME to us | C2 step 4 | |
| M365 loop break | transport-rule exception on our egress IPs | C step 3 | |
| Google loop break | to be found | D steps 2–3 | |
| Google hairpin viable despite "best effort" | to be found | D step 4 | |
| Provider IP ranges | M365 endpoints web service; `_spf.google.com` netblocks | — | |
| `Received:` header enough for skip listing and Gmail's gateway | pulled forward from 11c (2026-12-08) | A, B | |

## Clean up

Remove the transport rule and connectors (or set them to disabled), the Google routing rule and relay entry, and the MX records. Put `domains.inbound` back and reopen the security group.
