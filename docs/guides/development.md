# Development guide

Building, running and testing the code on your machine. There are two local setups:

| Setup | Runs | Use it for |
|---|---|---|
| [`deploy/local/`](#run-smtp-proxy-locally-no-k8s-required) | the proxy jar plus two Mailpit sinks (scanners optional) | working on smtp-proxy, policy rules and relaying |
| [`dev-setup/`](../../dev-setup/README.md) | the whole product in Docker Compose: portal, management-api, quarantine, scanners, mock OIDC | clicking through the portal and end-to-end manual testing |

They share ports, so only one runs at a time. For the Kubernetes stack and the automated E2E suite see [E2E tests on kind](e2e-kind.md).

## Prerequisites

| Tool | Minimum version | Install |
|---|---|---|
| Java | 25 (25.0.5 or later) | `sdk install java 25-tem` or package manager |
| Maven | 3.9 | `sdk install maven` or package manager |
| Docker | 24 + BuildKit | [docs.docker.com](https://docs.docker.com/get-docker/) |
| kind | 0.24 | `go install sigs.k8s.io/kind@v0.24.0` |
| kubectl | 1.29 | [kubernetes.io/docs](https://kubernetes.io/docs/tasks/tools/) |
| helm | 3.14 | `brew install helm` or package manager |
| swaks | any | `brew install swaks` or `apt install swaks` |
| jq | any | `brew install jq` or `apt install jq` |

Verify:
```bash
java -version        # openjdk 21
mvn -version         # Apache Maven 3.9.x
docker info          # running
kind version         # kind v0.24.x
helm version         # v3.x
```

`kind`, `kubectl` and `helm` are only needed for [E2E tests on kind](e2e-kind.md).

## Build all modules

```bash
git clone <repo-url>
cd smtp-mail-proxy
mvn package -DskipTests
```

This produces:
- `smtp-proxy/target/smtp-proxy-1.0.0-SNAPSHOT.jar` — fat jar (shade plugin)
- `management-api/target/management-api-1.0.0-SNAPSHOT.jar` — Spring Boot fat jar
- `quarantine-service/target/quarantine-service-1.0.0-SNAPSHOT.jar` — Spring Boot fat jar

## Run smtp-proxy locally (no K8s required)

The proxy routes mail by the port it arrives on, so local development uses **two** mail servers. `deploy/local/` runs them as [Mailpit](https://mailpit.axllent.org/) containers (catch-all SMTP sinks with a web UI and REST API) through Docker Compose:

```
 INBOUND   swaks ──► proxy :2525 ──────────────────► mail-inbound   smtp :2526   UI http://localhost:8026
           (internet → customer)                         (plays the customer's MTA)

 OUTBOUND  swaks ──► proxy :2587 (AUTH dev/devpass) ─► mail-outbound  smtp :2527   UI http://localhost:8027
           (customer → internet)                         (plays the smarthost / the internet)
```

```bash
mvn -pl smtp-proxy -am package -DskipTests

./deploy/local/run.sh up          # start mail-inbound + mail-outbound
./deploy/local/run.sh proxy       # terminal 2: run the proxy jar with deploy/local/dev.env
./deploy/local/run.sh test        # send one message each way, plus a blocked .exe, and check the results
./deploy/local/run.sh clear       # empty both inboxes
./deploy/local/run.sh down        # stop everything
```

For the whole product locally (portal, management-api, quarantine, scanners) use
[`dev-setup/`](../../dev-setup/README.md) instead. The two share ports, so only one runs at a time:
`./dev-setup/stop-local-stacks.sh` stops either (see *Switching between setups* there).

Send mail yourself:
```bash
# inbound: lands in http://localhost:8026
swaks --server localhost:2525 --helo sender.test \
      --from alice@external.test --to bob@customer.test

# outbound: submission requires AUTH (SMTP_AUTH_CREDENTIALS=dev:devpass); lands in http://localhost:8027
swaks --server localhost:2587 --helo laptop.test -a PLAIN -au dev -ap devpass \
      --from bob@customer.test --to carol@external.test
```

| File | Purpose |
|---|---|
| `deploy/local/compose.yaml` | Mailpit ×2, plus ClamAV and Presidio under the `scanners` profile |
| `deploy/local/dev.env` | Proxy env vars (ports above, TLS off, metrics on `:9080`) |
| `deploy/local/policy.yaml` | No scanner containers needed: relays everything except blocked attachment types (`.exe`, `.sh`, `.bat`), which get a 550 |
| `deploy/local/policy-scanners.yaml` | ClamAV + Presidio enabled, with malware → REJECT and PII → QUARANTINE rules |

**Testing policy rules.** Engines disabled in the policy's `scanning` section are skipped, so `policy.yaml` works without any scanner containers. If a policy enables an engine that can't be reached, every message is deferred with `451 4.7.0` (fail-closed; see [When a scanner is down](../reference/policy.md#scanning-quarantine-and-webhook-settings)), so disable the engines you aren't running. `BLOCKED_MIME_TYPE` rules match only Tika's `BlockedMimeType` result. To exercise the ClamAV and Presidio rules, start the scanners too:

```bash
./deploy/local/run.sh up --scanners      # adds ClamAV :3310 and Presidio :5002
./deploy/local/run.sh proxy --scanners   # uses policy-scanners.yaml

swaks --server localhost:2525 --helo t.test --from a@external.test --to b@customer.test \
      --body 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
# <** 550 Malware detected
swaks --server localhost:2525 --helo t.test --from a@external.test --to b@customer.test \
      --body 'Please process card 4111 1111 1111 1111 exp 12/28'
# <-  250 OK: Message accepted (held for review)   — nothing arrives in mail-inbound
```

Policy fields are documented in the [policy reference](../reference/policy.md); every environment variable is in the [configuration reference](../reference/configuration.md).

## Unit tests

Run all module tests:
```bash
mvn test
```

Run a single module:
```bash
mvn -pl smtp-proxy -am test
mvn -pl policy-engine -am test
```

Run a specific test class:
```bash
mvn -pl smtp-proxy -am test -Dtest=SmtpEnvelopeValidatorTest -Dsurefire.failIfNoSpecifiedTests=false
```

| Module | What's covered |
|---|---|
| `common` | Mail direction, relay routing, policy domains/limits, tenant IDs and context |
| `scan-pipeline` | ClamAV, Presidio, Tika, OpenNLP unit tests + ClamAV integration (Docker) |
| `policy-engine` | YAML loader, rule evaluator, action dispatcher |
| `smtp-proxy` | Envelope validator, fuzz tests, TLS, policy integration, relay E2E (GreenMail), policy relay routing, relay STARTTLS, quarantine HTTP store |
| `management-api` | Customers, policies and delivery to the proxy, tenant API keys, SMTP users, multi-tenancy isolation, portal logins/CORS/browser API, provisioning, quarantine pass-through, audit and portal visibility, OpenAPI export |
| `quarantine-service` | Ingest, paging and filters, headers, release routing, expiry, multi-tenancy isolation |

Integration tests that need containers (ClamAV, Postgres) use Testcontainers, so Docker must be running. Skip them with:
```bash
mvn test -Dexclude="**/*IntegrationTest*"
```

## Customer portal (`portal/`)

React 18 + TypeScript + Vite SPA built with Fluent UI v9. It signs users in with OIDC (authorization code + PKCE, token kept in memory only) and calls management-api with a typed client generated from its OpenAPI document.

```bash
cd portal
npm ci
npm run dev        # http://localhost:5173, /api and /admin proxied to http://localhost:8080 (PORTAL_API_PROXY to change)
npm test           # Vitest: YAML/JSON policy round-trips, save/412 conflict flow, paging, config
npm run build      # type-check + dist/
npm run e2e        # Playwright + axe against the built dist/, fake IdP and API (npx playwright install chromium once)
```

`public/config.json` holds the runtime settings (`apiBaseUrl`, `oidc.authority`, `oidc.clientId`, `oidc.logoutUrl`); the Helm chart and `portal-deploy` write their own. After changing the management-api's endpoints, regenerate the client; CI fails when it's stale:

```bash
mvn -pl management-api -am test -Dtest=OpenApiExportTest -Dsurefire.failIfNoSpecifiedTests=false
npm --prefix portal run gen:api
```

Against the real stack on kind (mock OIDC server included): after `./deploy/kind/bootstrap.sh up`, run `./deploy/kind/portal-e2e.sh`. It seeds a customer, policy and 30 quarantined messages, then checks sign-in, a form edit that keeps the YAML comments and reaches the proxy (`smtp_policy_version`), paging and a bulk release.

Hosting: see [Customer portal (lean)](deploy-lean.md#customer-portal-lean) and [Portal hosting on S3 + CloudFront](deploy-eks.md#portal-hosting-on-s3--cloudfront).

## Building Docker images

All three images use multi-stage BuildKit builds (source → Maven build → slim JRE runtime, non-root user):

```bash
# From the repo root
DOCKER_BUILDKIT=1 docker build -f smtp-proxy/Dockerfile        -t smtp-proxy:local        .
DOCKER_BUILDKIT=1 docker build -f management-api/Dockerfile    -t management-api:local    .
DOCKER_BUILDKIT=1 docker build -f quarantine-service/Dockerfile -t quarantine-service:local .
```

The `--mount=type=cache,target=/root/.m2` layer caches Maven downloads across builds.
