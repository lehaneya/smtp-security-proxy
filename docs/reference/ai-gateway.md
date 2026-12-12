# AI gateway reference

`ai-gateway` is the shared service behind AI content inspection (Phase 10). Tenant proxies call it over internal DNS with their own tenant key; it reduces the message to text, asks an LLM which of the enabled risk categories the message shows, validates the answer and returns it. It is the **only** component that holds LLM provider keys: they never reach a tenant namespace.

Status: the service, the provider adapters, routing and the golden-set eval are built (10a), and so is data minimisation: text only, token cap and PII redaction (10b). Tenant proxies call it for business email compromise detection (10g) when their policy enables [`scanning.ai`](policy.md#ai-inspection), with `AI_GATEWAY_URL` set ([configuration](configuration.md)); the proxy sends a reduced message (address headers, subject, first text body; never attachments) and its deterministic BEC pre-checks as `features`. See the [roadmap](../roadmap.md#phase-10--ai-content-inspection-llm--planned).

## API

### `POST /v1/inspect`

| Header | Value |
|---|---|
| `X-Customer-Id` | the tenant (customer id) |
| `X-API-Key` | that tenant's key (`smpk_…`), the same key its proxy uses for the management API |
| `Content-Type` | `application/json` |

```json
{
  "direction": "INBOUND",
  "checks": ["BEC_PAYMENT_FRAUD", "BEC_IMPERSONATION", "BEC_DATA_REQUEST"],
  "context": { "bec": { "vips": [{ "name": "Dana Ruiz", "title": "CEO", "addresses": ["dana.ruiz@example.com"] }] } },
  "features": { "vipDisplayNameSpoof": true, "replyToFreeMail": true },
  "maxInputTokens": 4000,
  "rawMessage": "<the RFC 5322 message, base64>"
}
```

| Field | Meaning |
|---|---|
| `direction` | `INBOUND` or `OUTBOUND` |
| `checks` | categories to evaluate; every one must belong to `direction` (table below) |
| `context` | the tenant's `scanning.ai` context (VIPs, vendors, facts, pricing, brand voice), any JSON object up to `AI_MAX_CONTEXT_BYTES` |
| `features` | signals the proxy's deterministic pre-checks computed (lookalike domain, VIP display-name spoof, Reply-To on free mail …) and, with sender history on, what the history knows (first contact, new domains, a known vendor's changed payment details), a JSON object up to 4 KB |
| `rawMessage` | the whole message, base64, up to `AI_MAX_MESSAGE_BYTES` decoded |
| `maxInputTokens` | optional: the tenant's own cap on the email part (below). It can only lower `AI_MAX_INPUT_TOKENS`; a higher value is ignored, 0 or less is a 400. Set by the policy's `scanning.ai.maxInputTokens` |

`200` answer:

```json
{
  "provider": "anthropic",
  "model": "claude-sonnet-5-5",
  "findings": [
    { "category": "BEC_IMPERSONATION", "confidence": 0.93, "severity": "HIGH",
      "reason": "Gift card request; sender claims to be the CEO from free mail" }
  ]
}
```

An empty `findings` array means nothing was flagged. `confidence` is 0 to 1, `severity` is `LOW`, `MEDIUM` or `HIGH`, and `reason` (at most 200 characters) names the requested action and the claimed identity. It never quotes the message.

Errors are `{"error": "<KIND>"}`. The proxy applies the tenant's `failMode` to every non-200 answer:

| Status | `error` | When |
|---|---|---|
| 400 | `BAD_REQUEST` | invalid JSON, unknown or wrong-direction category, bad base64, unparseable message (with a `detail`) |
| 413 | `TOO_LARGE` | body or decoded message over the cap |
| 401 | `UNAUTHENTICATED` | missing, wrong, revoked or another tenant's key |
| 402 | `NO_AI_ADDON` | the operator hasn't given the tenant an AI budget ([budgets](#budgets-and-metering)) |
| 402 | `BUDGET_EXHAUSTED` | the tenant has used this month's token budget |
| 503 | `KEY_CHECK_UNAVAILABLE` | management API unreachable, so the key can't be checked |
| 503 | `REDACTION_UNAVAILABLE` | the Presidio analyzer failed, timed out or gave an unusable answer; nothing was sent to the provider |
| 503 | `RATE_LIMITED` | the provider answered 429; `Retry-After` is passed on (30 s when the provider gave none) |
| 503 | `PROVIDER_ERROR` | other provider failure or connection error |
| 503 | `INVALID_OUTPUT` | the reply wasn't JSON, broke the schema, named a category that wasn't enabled, or was cut off |
| 503 | `REFUSED` | the provider declined (safety refusal, blocked prompt) |
| 503 | `UNCONFIGURED` | no key for the selected provider, or the provider refused the key |
| 504 | `TIMEOUT` | no answer within `AI_TIMEOUT_SECONDS` |

### Categories

| Direction | Categories |
|---|---|
| `INBOUND` | `BEC_PAYMENT_FRAUD`, `BEC_IMPERSONATION`, `BEC_DATA_REQUEST`, `PHISHING`, `SOCIAL_ENGINEERING` |
| `OUTBOUND` | `BEC_ACCOUNT_TAKEOVER`, `SOURCE_CODE_LEAK`, `FINANCIAL_DATA_LEAK`, `PROPRIETARY_LEAK`, `TONE`, `OFF_BRAND`, `UNAPPROVED_PRICING`, `UNSUPPORTED_CLAIM` |

The definitions the model sees are in [`prompts/system.md`](../../ai-gateway/src/main/resources/prompts/system.md). The enum is `com.smtpproxy.common.ai.AiCategory`.

### Health and metrics

`/actuator/health/liveness`, `/actuator/health/readiness` and `/actuator/prometheus` need no key. AI metrics are listed in [metrics](metrics.md#ai-gateway); each call also logs one line (below).

## Authentication

A request passes only when `X-API-Key` is a live tenant key **of the tenant named in `X-Customer-Id`**. The gateway checks it with the management API, `GET /api/v1/customers/{id}/key-check` with the presented key ([management API](management-api.md#api-keys)), so revocation stays in one place. Answers are cached under a hash of (tenant, key), never the key itself: 60 s for a valid key (a revoked key stops working within a minute), 10 s for a refused one. The operator key and the policy-reader key are refused.

## What reaches the provider (data minimisation)

The gateway does all of this itself, on the raw message, so an older or misconfigured proxy can't send more. In order:

1. **Text only.** From the parsed `rawMessage` it keeps the decoded `Subject`, `From`, `Reply-To`, `To`, `Cc` and `Date` headers (1,000 characters each), and the first `text/plain` part that isn't an attachment, else the text of the first `text/html` part (scripts, styles and tags removed), cut at `AI_MAX_BODY_CHARS`. Attachments, inline images, forwarded messages (`message/rfc822`) and every other part are skipped without being read.
2. **Token cap.** Headers plus body must fit `AI_MAX_INPUT_TOKENS` (default 8,000), or the tenant's lower `maxInputTokens`. The body is cut to fit, at a word boundary, and the model sees `[body truncated]`. Headers are always kept; if they alone fill the cap, the body is empty. Instructions, tenant context and features aren't counted: they are capped separately (`AI_MAX_CONTEXT_BYTES`, 4 KB of features) and the first two are read from the prompt cache. Tokens are **estimated**, provider-neutrally and on the high side: one per 3 ASCII characters, one per other character. English prose runs nearer 4 characters a token, so the real count is usually lower.
3. **PII redaction.** The subject and the body go to the shared Presidio analyzer (`POST /analyze`, one call). Every span of a type in `AI_REDACT_ENTITIES` scoring at least `AI_REDACT_SCORE_THRESHOLD` becomes a typed placeholder, and the model is told what the placeholders mean:

   | Original | Sent |
   |---|---|
   | `IBAN GB82 WEST 1234 5698 7654 32` | `IBAN <IBAN_CODE>` |
   | `card 4111 1111 1111 1111` | `card <CREDIT_CARD>` |
   | `account 4839201174`, `+1 (415) 555-0134` | `account <US_BANK_NUMBER>`, `<PHONE_NUMBER>` |
   | `dana.ruiz.ceo@gmail.com` | `<EMAIL_ADDRESS>@gmail.com` |
   | `SSN 123-45-6789` | `SSN <US_SSN>` |

   - An email address keeps its **domain**: a free-mail or lookalike domain is the BEC and phishing signal, the local part is the personal data.
   - **Not redacted:** names, places, dates, amounts and URLs. Impersonation and phishing checks are judged on exactly these. The address headers (`From`, `Reply-To`, `To`, `Cc`) are kept too: who writes to whom is what BEC detection judges.
   - Overlapping spans become one placeholder of the strongest type: higher score, then longer span, then anything over `PHONE_NUMBER`, Presidio's catch-all for digit runs. As in the Presidio scan engine, a local pattern adds formatted US SSNs, which Presidio's own recognizer skips or scores low.
   - The body is redacted a little past the token cut and cut to size afterwards, so a number that straddles the cut is redacted whole, never left half-visible.
   - Presidio analyses in English (`language: en`). Its pattern recognizers (cards, IBANs, email, phone, IP) work in any language; context words that raise scores are English.
   - **Fail closed:** if Presidio is down, times out (`AI_PRESIDIO_TIMEOUT_SECONDS`) or answers anything unusable, the call ends in `503 REDACTION_UNAVAILABLE` and nothing reaches the provider. The proxy then applies the tenant's `failMode`, as for any other failure.
   - `AI_REDACT_PII=false` turns redaction off, for a tenant-dedicated self-hosted model (10f) or a lab. The gateway logs a warning at startup. With redaction on (the default) and no `AI_PRESIDIO_URL`, the service doesn't start.

PII redaction protects the provider hop. It doesn't replace the `PII_DETECTED` rules: those still see the whole message, attachments included, through the Presidio scan engine on the proxy.

**Logging:** prompts, messages, model replies and Presidio answers are never logged, and errors never carry their text. Each call logs one line: tenant, provider, model, direction, the categories with their confidence, latency, token counts (input, output, cache reads), the estimated email tokens, whether the body was truncated, and how many placeholders of each type were inserted (`redacted={IBAN_CODE=1}`), never the values.

## Providers

### Data retention and training (operator checklist)

Redaction narrows what leaves, but subject and body text still reach the provider. Use only accounts and plans that **don't train on inputs**, and ask for **zero data retention** where the provider offers it. None of this can be set per request (except OpenAI's `store`), so it is the operator's job, per account. What the providers documented in December 2026; check the linked pages before you rely on it:

| Provider | Training on API inputs | Default retention | Zero data retention | What to do |
|---|---|---|---|---|
| Anthropic | Not used for training without express permission ([commercial terms](https://www.anthropic.com/legal/commercial-terms)) | 30 days | By agreement with Anthropic sales, per organisation; the organisation's privacy settings then show it ([API and data retention](https://platform.claude.com/docs/en/build-with-claude/api-and-data-retention)). Safety-classifier results are kept even under ZDR, and some models need 30-day retention and aren't available under ZDR | Use a commercial organisation key, request ZDR, and check the model is ZDR-eligible before choosing it |
| Google Gemini API | Paid tier: not used to improve products. **Free tier and the "Contributor" tier: may be used** ([ZDR](https://ai.google.dev/gemini-api/docs/zdr)) | Paid tier: prompts and replies kept for a limited time for abuse monitoring; opt-in logging keeps 55 days ([logging policy](https://ai.google.dev/gemini-api/docs/logs-policy)) | By exception request for the project; Google points customers who need guaranteed ZDR to Vertex AI | Billing-enabled project only, never the free tier; leave data logging off; request the abuse-monitoring exception |
| OpenAI | Not used for training by default ([your data](https://developers.openai.com/api/docs/guides/your-data)) | 30 days of abuse-monitoring logs for `/v1/chat/completions` | Modified Abuse Monitoring or ZDR, by OpenAI approval per organisation or project | Request ZDR. The adapter sends `store: false`, so no completion is kept as a stored conversation |
| Self-hosted (vLLM, Ollama; 10f) | — | Whatever the operator runs | — | No data leaves the cluster; redaction can be turned off for that tenant's dedicated gateway |

Don't make a provider the default until its account meets this, as well as the [golden-set](#golden-set-eval) thresholds.

### Adapters

| `AI_PROVIDER` | API | Structured output | Key |
|---|---|---|---|
| `anthropic` (default) | Messages API, `anthropic-version: 2026-10-21` | `output_config.format` (JSON schema). Forced tool use isn't used: current Claude models reject it | `AI_ANTHROPIC_API_KEY` |
| `gemini` | `models/{model}:generateContent` | `responseMimeType: application/json` + `responseSchema` (Gemini's schema dialect) | `AI_GEMINI_API_KEY` |
| `openai` | OpenAI-compatible Chat Completions (OpenAI; vLLM / Ollama for self-hosted models in 10f) | `response_format: json_schema`, `strict: true` | `AI_OPENAI_API_KEY` |

The adapters use the JDK `HttpClient`, no vendor SDKs. The prompt and the verdict JSON Schema are provider-neutral (`VerdictSchema`); each adapter only maps them to its API. The schema uses only keywords every provider accepts; confidence range, reason length and "only enabled categories, each once" are checked after parsing.

**Prompt layout for caching.** Every request has three parts, in this order: the fixed instructions (the same for every tenant), the tenant context serialised canonically (sorted keys, so the same context always gives the same bytes), then the message part (direction, enabled checks, features, email). Anthropic gets a cache breakpoint on each of the first two system blocks, so from a tenant's second message both are read from the prompt cache; Gemini and OpenAI cache the stable prefix automatically. Cache reads are in the log line.

**Default model.** `claude-sonnet-5-5` with `AI_ANTHROPIC_EFFORT=low`, chosen on the golden set (19 samples, three runs each, 2026-12-08):

| Model | Result | Stray labels at 0.5 | Controls flagged | Missed | Mean latency | ≈ per message |
|---|---|---|---|---|---|---|
| `claude-sonnet-5-5` | pass ×3 | 0 | 0 | 1 label in 57 sample-runs | 1.4 s | $0.002 |
| `claude-haiku-5-5` | fail ×3 | 3–5 per run | the known vendor's W-9 request, every run (0.55) | 0 | 1.6 s | $0.0001 |

Haiku catches every fraud but adds secondary BEC categories and flags a genuine near-miss, and it ignores the "nothing below 0.5" rule; at the 0.8 quarantine level it had 0–1 stray labels. A wrong quarantine costs far more than the difference, so Sonnet is the default; Haiku can be set per tenant (override file) or come back as a cheaper tier once it passes. A different provider or model becomes the default only after it meets the [golden-set](#golden-set-eval) thresholds.

## Budgets and metering

Each tenant has a monthly token budget, part of its AI add-on, that only an operator sets: `PUT /admin/v1/tenants/{id}/ai-plan` on the [management API](management-api.md#ai-usage-and-budget). Before each model call the gateway reads the tenant's usage (`GET /api/v1/customers/{id}/ai-usage`, with the tenant's own key, cached 30 s); after it, it reports the call's input and output tokens (`POST` to the same path). Prompt-cache reads are not counted.

- No budget set: `402 NO_AI_ADDON`. Budget used up: `402 BUDGET_EXHAUSTED`. Either way nothing reaches the provider and the proxy applies the tenant's `failMode` (normally: delivered with `X-SmtpProxy-AI: unscanned`).
- The calls already in flight when a budget runs out still finish, so a budget can be overrun by a few calls.
- If the management API can't be reached, a status up to 10 minutes old is used; with none, the call goes ahead and a warning is logged. The key check fails closed, which bounds how long that lasts.
- At 80% and 100% the management API sends the tenant's policy webhook an `ai_budget` event, once each per month.

`AI_METERING_ENABLED=false` turns all of this off (no budgets, no reports): only for a self-hosted model or tests.

## Configuration

All settings, with defaults, are in [`ai-gateway/src/main/resources/application.yml`](../../ai-gateway/src/main/resources/application.yml). Tenants can change none of them.

| Variable | Default | Meaning |
|---|---|---|
| `AI_KEY_CHECK_URL` | *(required)* | management API base URL, e.g. `https://management-api:8080`; also where usage is read and reported |
| `AI_METERING_ENABLED` | `true` | enforce and report monthly token budgets ([above](#budgets-and-metering)) |
| `AI_PROVIDER` | `anthropic` | default provider: `anthropic`, `gemini` or `openai` |
| `AI_MODEL` | `claude-sonnet-5-5` | default model |
| `AI_ANTHROPIC_API_KEY`, `AI_GEMINI_API_KEY`, `AI_OPENAI_API_KEY` | — | provider keys; a provider without one answers `UNCONFIGURED` |
| `AI_ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | |
| `AI_ANTHROPIC_EFFORT` | `low` | `output_config.effort`; blank sends none (for models without it) |
| `AI_GEMINI_BASE_URL` | `https://generativelanguage.googleapis.com` | |
| `AI_OPENAI_BASE_URL` | `https://api.openai.com/v1` | including `/v1` |
| `AI_MAX_OUTPUT_TOKENS` | `4096` | output cap per call, thinking included |
| `AI_TIMEOUT_SECONDS` | `8` | whole provider call |
| `AI_MAX_MESSAGE_BYTES` | `1048576` | decoded `rawMessage` cap |
| `AI_MAX_CONTEXT_BYTES` | `16384` | `context` cap |
| `AI_MAX_BODY_CHARS` | `50000` | extracted body cut-off (a memory guard; the token cap usually cuts first) |
| `AI_MAX_INPUT_TOKENS` | `8000` | estimated tokens for the email (headers plus body); a request can only lower it |
| `AI_REDACT_PII` | `true` | PII redaction with Presidio before every provider call |
| `AI_PRESIDIO_URL` | *(required while redaction is on)* | Presidio analyzer base URL, e.g. `https://presidio-analyzer:3443` |
| `AI_PRESIDIO_TIMEOUT_SECONDS` | `3` | one analyzer call; it comes on top of `AI_TIMEOUT_SECONDS` |
| `AI_REDACT_ENTITIES` | `CREDIT_CARD,CRYPTO,EMAIL_ADDRESS,IBAN_CODE,IP_ADDRESS,MEDICAL_LICENSE,PHONE_NUMBER,UK_NHS,US_BANK_NUMBER,US_DRIVER_LICENSE,US_ITIN,US_PASSPORT,US_SSN` | Presidio types replaced by placeholders (unknown names are ignored by Presidio) |
| `AI_REDACT_SCORE_THRESHOLD` | `0.4` | minimum analyzer score. At 0.4 Presidio 2.2.362 catches account and phone numbers but not bare invoice numbers (0.05) |
| `AI_TENANT_OVERRIDES_FILE` | — | per-tenant routing, below |
| `INTERNAL_CA_FILE` | — | trust the internal CA (added to the system CAs, which the provider APIs need) |

### Per-tenant overrides (operator only)

`AI_TENANT_OVERRIDES_FILE` names a YAML file, mounted from a Secret, that routes chosen tenants elsewhere. Every field is optional and falls back to the default:

```yaml
globex:                         # a tenant on its own self-hosted model (10f)
  provider: openai
  model: llama-3.3-70b-instruct
  baseUrl: http://vllm.globex-ai.svc:8000/v1
  apiKeyEnv: AI_GLOBEX_VLLM_KEY # must be an AI_* variable
initech:
  model: claude-sonnet-5-5
```

The file is checked at startup: unknown provider, malformed model id, non-http(s) URL, a tenant id that isn't valid, or an `apiKeyEnv` outside `AI_*` stops the service.

## Golden-set eval

Labelled sample emails in [`ai-gateway/src/test/resources/golden/`](../../ai-gateway/src/test/resources/golden/README.md), with per-category precision/recall minimums in `thresholds.yaml`. The first set covers BEC (10g): a CEO gift-card request, an urgent CEO wire, a vendor bank change from a lookalike domain, an invoice redirect, a W-2 request, a payroll direct-deposit change, a contact-list request, MFA-code, employee-SSN and aging-report requests, and an outbound account takeover, plus benign controls (a real vendor invoice, an internal wire thread, an HR reminder, a newsletter, an outbound invoice, an internal report request, a known vendor's portal-only W-9 request, a payroll provider reminder) that must get no finding.

It calls the real provider and costs money, so it isn't part of `mvn test`. The samples go through the gateway's own minimisation; set `AI_PRESIDIO_URL` to redact them as in production (the report's header says whether redaction was on):

```bash
docker run -d --rm -p 127.0.0.1:5002:3000 mcr.microsoft.com/presidio-analyzer:2.2.362
AI_PROVIDER=anthropic AI_MODEL=claude-sonnet-5-5 AI_ANTHROPIC_API_KEY=… AI_PRESIDIO_URL=http://localhost:5002 \
  mvn -pl ai-gateway -am verify -Peval
```

CI never runs it: the `eval` tag is excluded from every build without `-Peval`, and the CI workflow has no provider key. To run it on GitHub, start the manual workflow **AI eval (manual, paid)** (`.github/workflows/ai-eval.yml`) from the Actions tab or with `gh workflow run ai-eval.yml -f model=claude-sonnet-5-5 -f runs=3`. The workflow runs Presidio as a service container, so its runs are always redacted. It needs the provider's key as a repository secret (`AI_ANTHROPIC_API_KEY`, `AI_GEMINI_API_KEY` or `AI_OPENAI_API_KEY`), shows each run's report in the job summary and keeps them as the `eval-reports` artifact for 30 days. Only people with write access to the repository can start it.

Each sample has `expected` categories (must be found) and may have `allowed` ones: defensible secondary labels, such as impersonation on a lookalike vendor's bank change, which count neither as hits nor as false positives. They are labelled from the message, never from a model's output; a false-positive control allows nothing.

The report (`ai-gateway/target/eval-report.md`) lists precision and recall per category, flagged controls, errors, tokens, latency and every sample's findings; the run fails below the thresholds. A sample whose call failed counts as a miss.

**Latest run** (2026-12-11, `claude-sonnet-5-5`, effort `low`, redaction on, 44 samples covering every category, including two with sender-history features: a known vendor's real mailbox sending CHANGED bank details, and the same vendor quoting KNOWN details): **pass**, every category at precision and recall 1.00 except `BEC_IMPERSONATION` at 0.83 precision (a 0.50 secondary label on the shared-document phishing sample; the minimum is 0.8); no control flagged; mean latency 1.5 s. The BEC samples still pass with `<IBAN_CODE>` / `<US_BANK_NUMBER>` placeholders in place of the numbers. Two earlier runs that day each failed one category on a single low-confidence secondary label (0.5–0.55), and one reply ran into `max_tokens`; two labels were widened where the message really does carry the second category (an all-caps subject against a "no all-caps" brand voice; a launch date and price cut that `facts` and `approvedPricing` lack). The Gemini adapter has not been run against the golden set yet (#19).

## Deployment

| Environment | Manifest | Provider keys |
|---|---|---|
| kind | [`deploy/kind/23-ai-gateway.yaml`](../../deploy/kind/23-ai-gateway.yaml) | none: the E2E suite checks the key path and expects `503 UNCONFIGURED` |
| lean | [`deploy/aws-lean/k8s/22-ai-gateway.yaml`](../../deploy/aws-lean/k8s/22-ai-gateway.yaml) | optional SSM SecureStrings `${SSM_PREFIX}/ai-anthropic-api-key`, `ai-gemini-api-key`, `ai-openai-api-key`, synced to Secret `ai-gateway-secrets` by `host/deploy.sh` |
| dev-setup | `ai-gateway` service in [`dev-setup/compose.yaml`](../../dev-setup/compose.yaml), plain HTTP on 8443 | from your shell's `AI_*_API_KEY` |
| EKS | not yet: follows the EKS platform manifests (#22) | — |

Every environment points `AI_PRESIDIO_URL` at the shared `presidio-analyzer` (HTTPS through its ghostunnel sidecar on kind and lean, plain HTTP in dev-setup). The gateway serves HTTPS on 8443 with the internal CA's certificate (Secret `ai-gateway-tls`). Proxy pods may reach it: 8443 is in the smtp-proxy chart's `networkPolicy.inClusterEgressPorts`. It needs egress to the provider APIs on 443.
