# E2E tests on kind

The `deploy/kind/` directory contains a full-stack kind cluster with all dependencies wired together.

## Everything in one command

```bash
./deploy/kind/run-all.sh [--unit] [--fresh] [--down] [--skip-portal]
```

It stops the `dev-setup/` and `deploy/local/` stacks (they share ports; their data is kept), builds the portal, runs [`e2e-test.sh`](#4-run-e2e-scenarios) (Maven package, the three images, kind bootstrap with fresh databases, security suite), then [`portal-e2e.sh`](development.md#customer-portal-portal) against the same cluster, and prints a pass/fail summary. Before the security suite it takes off the API-policy env vars a previous `portal-e2e.sh` run left on `deploy/smtp-proxy`, so it can be run again and again on the same cluster. The whole run is logged to `reports/e2e-all-<timestamp>.log`.

| Option | Effect |
|---|---|
| `--unit` | also run `mvn test` and the portal's vitest first |
| `--fresh` | delete the kind cluster first |
| `--down` | delete the kind cluster at the end |
| `--skip-portal` | skip the portal build and browser tests |

The sections below are the same steps by hand.

## Stack

| Component | Image | Purpose |
|---|---|---|
| `postgres` | `postgres:16-alpine` | Databases for management-api and quarantine-service |
| `s3` | `localstack/localstack:3.4` | S3-compatible quarantine object storage |
| `clamav` | `clamav/clamav:1.4` | Virus scanner |
| `presidio-analyzer` | `mcr.microsoft.com/presidio-analyzer` | PII detection |
| `mailhog` | `mailhog/mailhog:v1.0.1` | Upstream MTA + HTTP UI at port 8025 |
| `mock-oidc` | `ghcr.io/navikt/mock-oauth2-server` | OpenID provider for the portal's browser tests |
| `management-api` | `management-api:local` | Policy REST API |
| `quarantine-service` | `quarantine-service:local` | Quarantine store |
| `smtp-proxy` | `smtp-proxy:local` | The proxy under test |
| `ai-gateway` | `ai-gateway:local` | Shared LLM inspection (Phase 10a). No provider key on kind: the suite checks its tenant-key path and expects `503 UNCONFIGURED` |

## 1. Build all images

Build the three local images as shown in [Building Docker images](development.md#building-docker-images) (`./deploy/kind/e2e-test.sh` does this for you).

## 2. Start the cluster

```bash
./deploy/kind/bootstrap.sh up
```

This creates the kind cluster `smtp-proxy-e2e`, loads the three local images, applies all manifests in order, and waits for each deployment to become `Available`. Takes ~3–5 minutes on first run (ClamAV signature download).

Check status:
```bash
./deploy/kind/bootstrap.sh status
```

## 3. Port-forward the services

```bash
kubectl -n smtp-e2e port-forward svc/smtp-proxy          12525:2525 &
kubectl -n smtp-e2e port-forward svc/quarantine-service  18081:8081 &
kubectl -n smtp-e2e port-forward svc/mailhog             18025:8025 &
```

## 4. Run E2E scenarios

Automated local E2E security suite:
```bash
./deploy/kind/e2e-test.sh
```

The script builds the three local images, starts the kind stack, opens temporary
port-forwards, runs SMTP/API/quarantine/metrics security checks, and cleans up
its port-forward processes on exit. Each run writes raw logs, a TSV file of
individual test results, and an HTML/PDF report under
`reports/e2e-kind-<timestamp>/` when LibreOffice is available for PDF export.
The report includes pass/fail counts, each test name, result details, detected
findings, captured Kubernetes status, and service log excerpts. It requires the
[prerequisites](development.md#prerequisites), including
Docker, kind, kubectl, swaks, jq, and curl.

Manual smoke scenarios:

Provision the quarantine tenant before running the manual quarantine checks:
```bash
curl -s -X POST -H "X-API-Key: quarantine-dev-key" \
     http://localhost:18081/admin/v1/tenants/e2e_customer
```

**Test 1 — EICAR malware → REJECT**
```bash
swaks --to test@example.com --from sender@example.com \
      --server localhost:12525 --helo test.local \
      --header "Subject: EICAR test" \
      --body 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
# Expected: <<< 550 Malware detected
```

**Test 2 — PII credit card → QUARANTINE**
```bash
swaks --to test@example.com --from sender@example.com \
      --server localhost:12525 --helo test.local \
      --header "Subject: PII test" \
      --body 'Please process card 4111 1111 1111 1111 exp 12/28'
# Expected: <<< 250 OK: Message accepted (held for review)
# Mailhog receives nothing (http://localhost:18025)
```

**Test 3 — List quarantined messages**
```bash
curl -s -H "X-API-Key: quarantine-dev-key" \
     http://localhost:18081/api/v1/quarantine/e2e_customer | jq '.content[].id'
# Expected: one UUID, status=HELD
```

**Test 4 — Release quarantined message**
```bash
ID=$(curl -s -H "X-API-Key: quarantine-dev-key" \
     http://localhost:18081/api/v1/quarantine/e2e_customer \
     | jq -r '.content[0].id')

curl -s -X POST -H "X-API-Key: quarantine-dev-key" \
     http://localhost:18081/api/v1/quarantine/e2e_customer/$ID/release | jq '.status'
# Expected: "RELEASED"
# Mailhog now has 1 message (http://localhost:18025)
```

**Test 5 — Delete quarantined message**
```bash
curl -s -X DELETE -H "X-API-Key: quarantine-dev-key" \
     http://localhost:18081/api/v1/quarantine/e2e_customer/$ID
# Expected: HTTP 204

curl -s -H "X-API-Key: quarantine-dev-key" \
     http://localhost:18081/api/v1/quarantine/e2e_customer | jq '.page.totalElements'
# Expected: 0
```

## 5. Tear down

```bash
./deploy/kind/bootstrap.sh down
```
