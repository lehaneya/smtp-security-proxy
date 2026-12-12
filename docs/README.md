# Documentation

Written for developers and operators. Start with the [project README](../README.md) for the overview and quick start.

## Guides: doing things

| Guide | Read it when you want to… |
|---|---|
| [Development](guides/development.md) | build, run the proxy locally with `deploy/local/`, run unit tests, work on the portal, build images |
| [Local full stack](../dev-setup/README.md) | run every service plus the portal in Docker Compose and test by hand |
| [E2E tests on kind](guides/e2e-kind.md) | run the Kubernetes stack and the automated security suite |
| [QA test plan](guides/test-plan.md) | see what is tested and what isn't, the release criteria and severities, and which test covers which bug |
| [Deployment overview](guides/deployment.md) | choose lean or EKS, meet the shared prerequisites, verify, migrate, tear down |
| [Lean deployment](guides/deploy-lean.md) | run on one EC2 instance with k3s |
| [EKS deployment](guides/deploy-eks.md) | run on EKS with shared RDS and NLB, or host the portal on S3 + CloudFront |
| [Spike 11a: M365 and Google hairpin](guides/spike-11a.md) | run the four Phase 11 flows on test tenants by hand and record the decisions |

## Reference: looking things up

| Reference | Covers |
|---|---|
| [Policy](reference/policy.md) | every policy field: scanning, rules, direction, relays and TLS, domains, limits, webhooks, quarantine settings, Tika |
| [Configuration](reference/configuration.md) | smtp-proxy environment variables, and where every other service's settings are documented |
| [Management API](reference/management-api.md) | API keys, portal logins (OIDC), SMTP AUTH users, browser-facing API, audit log, provisioning |
| [Quarantine API](reference/quarantine-api.md) | quarantine endpoints, paging contract, filters, bulk actions, management-API pass-through |
| [AI gateway](reference/ai-gateway.md) | `POST /v1/inspect`, categories, tenant-key checks, providers, prompt caching, settings, golden-set eval |
| [Metrics and health](reference/metrics.md) | Prometheus metrics and health endpoints |

## Background

| Document | Covers |
|---|---|
| [Architecture](architecture.md) | directions, policy-unavailable behaviour, config delivery, multi-tenancy, key decisions, library versions |
| [Security](security.md) | CVE mitigations, container users, TLS |
| [Costing](costing.md) | AWS cost model for every tier |
| [Roadmap](roadmap.md) | ordered by priority: Phase 11 (M365 / Google Workspace) first, then pilot readiness and open bugs, Phase 10 (AI, BEC first), then the rest |
| [History: phases 1–9](history/phases.md) | what each finished phase built, with design notes |
| [Original brief](history/original-brief.md) | the design brief the project started from |

## Keeping docs current

Each topic lives in one place; link to it rather than repeating it. When behaviour changes, update the matching reference page in the same commit, and move finished roadmap items into `history/phases.md`.
