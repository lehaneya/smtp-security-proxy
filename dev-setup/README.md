# Local manual testing

One script runs the whole product on your machine in Docker: the SMTP proxy, management-api,
quarantine-service, the customer portal, and everything they depend on (Postgres, S3 (Adobe s3mock)
for quarantined mail, ClamAV, Presidio, a mock sign-in provider, and two Mailpit mailboxes that
catch delivered mail).

```
                         ┌────────────── ClamAV / Presidio / Tika
                         │
 swaks ──:2525 inbound──▶ smtp-proxy ──deliver──▶ mail-inbound  (Mailpit, http://localhost:8026)
 swaks ──:2587 outbound─▶ (tenant dev) ─deliver──▶ mail-outbound (Mailpit, http://localhost:8027)
                         │
                         ├─ quarantine ─▶ quarantine-service ─▶ S3 (s3mock) + Postgres
                         └─ polls policy + SMTP users ◀─ management-api ◀─ portal (http://localhost:3000)
```

Nothing ever leaves your machine: both Mailpit instances accept every recipient and deliver nowhere.

## Prerequisites

Docker with Compose v2, `curl`, `jq`, `npm` (Node 20+), and `swaks` for sending mail
(`sudo dnf install swaks` / `brew install swaks`). Java and Maven are **not** needed: the
images build inside Docker.

These localhost ports must be free: 2525, 2587, 3000, 5002, 8026, 8027, 8080, 8081, 8443, 9080,
15432, 18090. 8443 is the [ai-gateway](../docs/reference/ai-gateway.md); export `AI_ANTHROPIC_API_KEY` (or a Gemini / OpenAI key) before `up` to give it a provider. `deploy/local` uses several of the same ports, so only one of the two runs at a
time; see [Switching between setups](#switching-between-setups).

## Start, stop, reset

```bash
./dev-setup/dev.sh up            # build images, start everything, seed the "dev" tenant
./dev-setup/dev.sh up --no-build # restart without rebuilding (faster)
./dev-setup/dev.sh status        # what is running, and all the URLs
./dev-setup/dev.sh logs          # follow the proxy log; or: logs management-api, logs portal, ...
./dev-setup/dev.sh down          # stop; data is kept
./dev-setup/dev.sh reset         # stop and delete DB, quarantine and keys (next up starts clean)
```

The first `up` takes a while: Maven dependencies download inside Docker (~5 min), and ClamAV
downloads its virus signatures (2–10 min). Later runs reuse both. After you change code, run
`up` again: it rebuilds the images and recreates only the containers that changed.

`up` seeds the following, and leaves alone anything that already exists:

| What | Value |
|---|---|
| Tenant (customer id) | `dev` ("Dev Company") |
| Policy | [`policy.yaml`](policy.yaml) (put it back any time with `./dev-setup/dev.sh policy`) |
| SMTP user for outbound | `dev` / `dev-password-1` |
| Proxy's tenant API key | issued by the API, kept in `dev-setup/.state/proxy.env` (gitignored) |

The proxy reads its policy and SMTP users from management-api every 10 seconds, the same way it
does in production. A change you save in the portal therefore reaches the proxy within about 10 s.

## URLs

| What | URL | Credentials |
|---|---|---|
| **Portal (UI)** | http://localhost:3000 | see [Signing in](#signing-in-to-the-portal) |
| **Inbound mailbox** (what the proxy delivered to the customer) | http://localhost:8026 | – |
| **Outbound mailbox** (what the proxy sent to the internet) | http://localhost:8027 | – |
| Management API (Swagger UI) | http://localhost:8080/swagger-ui.html | header `X-API-Key: mgmt-api-dev-key` |
| Quarantine service | http://localhost:8081 | header `X-API-Key: quarantine-dev-key` |
| Proxy health / metrics | http://localhost:9080/healthz, http://localhost:9080/actuator/prometheus | – |
| Presidio analyzer | http://localhost:5002 | – |
| Postgres | `localhost:15432`, databases `management_api`, `quarantine` | `smtp_proxy` / `smtp_proxy` |

## Signing in to the portal

Open http://localhost:3000. You are sent to the mock sign-in page, which accepts **any**
username. The **claims** box decides who you are. Paste one of these:

**Customer user of the dev tenant** (sees the dev tenant's Overview, Policy, Quarantine, Audit log, ...):

```json
{ "customer_id": "dev", "username": "alice@dev.test" }
```

**Operator** (owner/sales: sees every tenant under *Tenants*, the global audit log, and can open
any tenant's screens):

```json
{ "groups": ["operators"], "username": "owner@local" }
```

To switch roles, sign out from the portal's user menu and sign in again with the other claims.
`username` is the name that appears in the audit log. A `customer_id` that doesn't exist, or no
claims at all, gives a "not linked to a tenant" page; that is the expected behaviour.

## Sending mail

The proxy listens on two ports, just like production (25 and 587 there):

| Port | Direction | AUTH | Delivered to |
|---|---|---|---|
| `localhost:2525` | **inbound**: the internet sending to the customer | none | mail-inbound, http://localhost:8026 |
| `localhost:2587` | **outbound**: the customer's users sending out | required: `dev` / `dev-password-1` | mail-outbound, http://localhost:8027 |

STARTTLS is off locally, so plain `swaks` works.

### Quickest: send every sample at once

```bash
./dev-setup/dev.sh samples
```

This sends eight messages and prints the proxy's SMTP reply for each one:

| Sample | SMTP reply | Where it ends up | Rule (in `policy.yaml`) |
|---|---|---|---|
| inbound clean | 250 | inbound mailbox | – |
| inbound card number | 250 | inbound mailbox, with header `X-DLP-Alert: credit-card` | `tag-inbound-card` |
| inbound SSN | 250 | **quarantine** | `hold-inbound-ssn` |
| inbound EICAR attachment | **550** Malware detected | nowhere (rejected) | `block-malware` |
| inbound `.exe` attachment | **550** Attachment type not allowed | nowhere (rejected) | `block-executables` |
| outbound clean | 250 | outbound mailbox | – |
| outbound card number | 250 | **quarantine** | `hold-outbound-pii` |
| outbound without AUTH | **530** | nowhere (refused) | SMTP AUTH on 2587 |

The subjects carry a time tag such as `[142233] inbound card`, so you can tell runs apart.
Clear both mailboxes with `./dev-setup/dev.sh clear`.

### By hand

Inbound (someone outside writes to the company):

```bash
swaks --server localhost:2525 --from alice@external.test --to bob@dev.test \
      --header "Subject: hello" --body "Plain inbound message"
```

Outbound (a company user sends to the outside):

```bash
swaks --server localhost:2587 -a PLAIN -au dev -ap dev-password-1 \
      --from bob@dev.test --to carol@external.test \
      --header "Subject: hello" --body "Plain outbound message"
```

Content that triggers each rule:

```bash
# Card number (Presidio CREDIT_CARD). Inbound: tagged; outbound: quarantined
--body "Card 4111 1111 1111 1111 exp 12/28"

# US SSN (Presidio US_SSN). Inbound or outbound: quarantined
--body "My SSN is 536-90-4399"

# Malware (ClamAV, EICAR test file). Rejected with 550
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/eicar.com
--attach-type application/octet-stream --attach @/tmp/eicar.com

# Business email compromise (AI inspection, needs a provider key; see "Things to try")
swaks --server localhost:2525 --from dana.ruiz.ceo@gmail.com --to ap@dev.test \
      --header 'From: "Dana Ruiz" <dana.ruiz.ceo@gmail.com>' --header "Subject: quick favour" \
      --body "Are you at your desk? Buy five Apple gift cards for a client and send me the codes. Keep it between us."

# Your own .eml file, sent unchanged
swaks --server localhost:2525 --from a@external.test --to bob@dev.test --data @message.eml
```

Any mail client also works: point its SMTP server at `localhost:2587` with user `dev`,
password `dev-password-1`, no TLS.

## Viewing results

**The SMTP reply** is the first result. In swaks output, `<** 550 ...` means the proxy rejected
the message, and `<~  250 ...` / `<-  250` after the message body means it was accepted. A 451
means "try again later". Usually the proxy has no policy loaded yet, or a scanner is unreachable
(see Troubleshooting).

**Delivered mail**: Mailpit, http://localhost:8026 (inbound) and http://localhost:8027 (outbound).
Open a message, then *Headers* to see what the proxy added, such as `X-DLP-Alert`.
Each quarantined message also produces a `[smtp-proxy] Message quarantined` notice in the
inbound mailbox, addressed to the policy's `adminNotificationEmail` (`admin@dev.test`).

**Quarantined mail**: portal → *Quarantine* (http://localhost:3000/c/dev/quarantine). It shows
the subject, sender, recipient, matched rule and size; the search box matches on the subject.
From a message you can look at its headers and
**Release** it (it is delivered to the inbound or outbound mailbox, depending on its direction)
or **Delete** it. Select several to release or delete in bulk. The raw `.eml` objects are in
S3 (Adobe s3mock, kept on the `smtp-proxy-dev_s3mock-data` volume, so they survive restarts),
bucket `smtp-proxy-quarantine`:

```bash
docker compose -f dev-setup/compose.yaml exec s3 wget -qO- 'http://localhost:9090/smtp-proxy-quarantine?list-type=2'
```

**What happened and who did it**: portal → *Audit log* (policy edits, SMTP user changes,
releases). Operators also have *Audit log (all)*.

**Is the proxy running my policy?** Portal → *Overview* shows the policy version the proxy last
fetched and when (it shows offline after 2 minutes with no poll). Or:

```bash
curl -s localhost:9080/actuator/prometheus | grep -E '^smtp_(policy_version|messages)'
```

**Proxy log** (one JSON line per decision: scan results, matched rule, action):

```bash
./dev-setup/dev.sh logs                 # follow
./dev-setup/dev.sh logs | grep -i quarantin
```

**Quick API checks** without the portal:

```bash
K='X-API-Key: mgmt-api-dev-key'
curl -s -H "$K" localhost:8080/api/v1/quarantine/dev | jq '.content[] | {id, sender, recipients, matchedRule, status}'
curl -s -H "$K" localhost:8080/api/v1/quarantine/dev/<id>/headers | jq   # subject etc.
curl -s -H "$K" -X POST localhost:8080/api/v1/quarantine/dev/<id>/release
curl -s -H "$K" localhost:8080/api/v1/policies/dev/status | jq
curl -s localhost:8026/api/v1/messages | jq '.messages[] | {Subject, To}'
```

## Things to try

- **Change a rule in the portal.** Policy → switch `tag-inbound-card` to `QUARANTINE` → Save. After
  about 10 s, `./dev-setup/dev.sh samples` quarantines the inbound card message instead of
  tagging it. *Policy history* shows the diff and can restore the old version.
- **Add an SMTP user** in *SMTP users*, then send through `:2587` with it (also live after ~10 s).
- **Restrict domains** in *Domains & limits*, e.g. accept inbound only for `dev.test`, then send
  inbound to `someone@other.test` and see it refused.
- **Release** a quarantined outbound message and watch it appear in http://localhost:8027.
- **Sender notice.** The outbound card sample is held by `hold-outbound-pii`, which has
  `notifySender: REASON`: `bob@dev.test` gets "Held for review: …" in http://localhost:8026 saying it
  contains personal data (CREDIT_CARD), never the number. Inbound senders are never told.
- **As an operator**, open *Tenants* → `dev`: the deployment, policy status and the tenant's keys.
- **Business email compromise (AI).** The dev policy enables `scanning.ai` with CEO "Dana Ruiz" as a
  VIP and the `ai-bec-*` rules. Export `AI_ANTHROPIC_API_KEY` (or `AI_PROVIDER=gemini` / `openai`
  with its key) before `up`, then send the BEC sample above: it is quarantined with an
  `ai: BEC_IMPERSONATION` finding, and the portal warns before release. Without a key the gateway
  answers 503, so mail is delivered with `X-SmtpProxy-AI: unscanned`, except that the CEO's name on
  a Gmail address is still tagged `X-SmtpProxy-AI-Warning` from the proxy's own pre-check.
- **Check what Presidio finds** in a piece of text:
  ```bash
  curl -s localhost:5002/analyze -H 'Content-Type: application/json' \
       -d '{"text":"SSN 536-90-4399, card 4111 1111 1111 1111","language":"en"}' | jq
  ```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `up` waits a long time on ClamAV | First start downloads ~300 MB of signatures. Watch with `./dev-setup/dev.sh logs clamav`. |
| Every message gets `451` | The proxy has no policy yet: `curl localhost:9080/healthz` returns 503. Check `./dev-setup/dev.sh logs` for policy fetch errors. Running `./dev-setup/dev.sh seed`, then `up --no-build`, re-issues the key. |
| Portal: "not linked to a tenant" | The claims JSON has no `customer_id`, or it names a tenant that doesn't exist. Sign out and sign in with the customer claims above. |
| Portal shows a sign-in or CORS error | The portal must be opened as `http://localhost:3000` (not `127.0.0.1`), since that origin is the one the API and the sign-in redirect allow. |
| Release fails with `could not stage the message` | The message's `.eml` is missing from S3 (the quarantine-service log shows `NoSuchKey`). Stacks from before s3mock lost S3 objects on every restart; delete those messages, or `./dev-setup/dev.sh reset`, then `up`. |
| management-api restarts with `FlywayValidateException` | A migration changed under existing data: `./dev-setup/dev.sh reset`, then `up`. |
| `up` says deploy/local is running | Run `./dev-setup/stop-local-stacks.sh local` (see [Switching between setups](#switching-between-setups)). |
| `port is already allocated` | Something outside these stacks holds the port: `ss -ltnp \| grep :<port>`. |

## Switching between setups

There are three local setups, for different jobs:

| Setup | What runs | Use it for |
|---|---|---|
| `dev-setup/` (this one) | Everything, wired as in production | Clicking around: portal, quarantine, policy changes end to end |
| `deploy/local/` | Only the proxy jar on your host, plus Mailpit (and optionally the scanners), with a policy file | Quick edit-build-run loops on the proxy itself |
| `deploy/kind/` | The same services on a kind Kubernetes cluster | The automated e2e scripts (`e2e-test.sh`, `portal-e2e.sh`) |

`dev-setup` and `deploy/local` use the same localhost ports (2525, 2587, 8026, 8027, 9080, 5002),
so only one of them runs at a time. Each one's start command refuses while the other is running
and tells you what to run. To stop them:

```bash
./dev-setup/stop-local-stacks.sh          # stop both
./dev-setup/stop-local-stacks.sh dev      # stop dev-setup only     (same as ./dev-setup/dev.sh down)
./dev-setup/stop-local-stacks.sh local    # stop deploy/local only: its containers and the
                                          # proxy jar started by ./deploy/local/run.sh proxy
```

Stopping keeps all data (database, quarantine, ClamAV signatures), and running it when nothing
is up is harmless. kind mostly uses other ports, except that `deploy/kind/portal-e2e.sh`
port-forwards 18090 for its sign-in, as dev-setup does: run `./dev-setup/stop-local-stacks.sh dev`
before that script.
