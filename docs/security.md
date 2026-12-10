# Security notes

## CVE mitigations

### CVE-2025-59419: Netty SMTP CRLF injection
`SmtpEnvelopeValidator` rejects CR/LF/NUL and their percent-encoded equivalents in MAIL FROM / RCPT TO before the state machine processes them. The connection is closed on violation.

### SMTP smuggling (CVE-2023-51764 / 51765 / 51766 class)
- **What ends DATA:** only `<CR><LF>.<CR><LF>`. A `.` line next to a bare LF is message content. The line decoder keeps each line's terminator, so `SmtpServerSessionHandler` can tell CRLF from a bare LF.
- **Lines relayed upstream:** `SmtpRelayClient` rewrites the body as CRLF lines and dot-stuffs again, treating a bare CR or LF as a line end. So no stray `\r.` or `\n.` reaches the next MTA.
- **Test:** `SmtpSmugglingIntegrationTest` (five variants).

### Message bytes
The body is relayed byte for byte (8BITMIME), apart from line endings, which become CRLF. Bytes are not decoded as UTF-8 on the way through. Test: `SmtpDataFidelityIntegrationTest`.

### CVE-2025-7962: Jakarta Mail command injection
**Jakarta Mail is not used anywhere.** `SmtpRelayClient` uses plain `java.net.Socket` with explicit SMTP command methods, with no string interpolation onto the wire.

## Service keys

- quarantine-service has no default `QUARANTINE_API_KEY`: it refuses to start without one. It compares keys in constant time.
- management-api has no default operator key (`MANAGEMENT_API_KEY`): it refuses to start without one, and compares every key in constant time. Its client key for quarantine-service (`QUARANTINE_API_KEY`) has no default either.

## Containers

- The smtp-proxy, management-api and quarantine-service images run as a non-root user (uid 1000). The smtp-proxy Helm chart runs it as uid 10001 with all capabilities dropped; the portal image runs nginx-unprivileged as uid 101.

## TLS

- Production TLS certificates come from cert-manager (Let's Encrypt).
- For development, `SMTP_TLS_SELF_SIGNED=true` (the default) generates a self-signed certificate at startup when no `SMTP_TLS_CERT_PATH` is set. See the [configuration reference](reference/configuration.md).
- Upstream relay TLS modes and certificate checks are described under [Relay routing](reference/policy.md#relay-routing). Whenever the relay negotiates TLS it verifies the upstream certificate (chain and host name); only a policy's lab-only `allowUnverifiedTls` turns that off. Env-configured relays use `OPPORTUNISTIC` unless `SMTP_RELAY_TLS_MODE` says otherwise.

## Post-quantum TLS

Phase 12 protects the hops the proxy itself terminates or originates against harvest-now-decrypt-later: recorded traffic that a future quantum computer could decrypt.

- **Key exchange.** The runtime is JDK 25.0.5+, whose TLS 1.3 supports the hybrid group X25519MLKEM768 (ML-KEM-768 + X25519, JEP 527). The SMTP listeners (STARTTLS and implicit TLS) and the relay client offer it first; classical groups stay as a fallback, so senders and upstreams without ML-KEM still connect. The order is `SMTP_TLS_NAMED_GROUPS` ([configuration](reference/configuration.md)). A relay with `requirePqcKeyExchange` offers only TLS 1.3 and only hybrid groups, and needs a verified certificate: post-quantum key exchange with an unauthenticated peer stops passive recording, not an active man in the middle.
- **Evidence.** Every handshake records protocol, cipher and group: in logs, in the `tls_kex_class` metric label ([metrics](reference/metrics.md#tls-key-exchange-post-quantum-readiness)) and on quarantined messages ([quarantine API](reference/quarantine-api.md)).
- **Internal hops.** The ghostunnel sidecars (ClamAV, Presidio) negotiate X25519MLKEM768 (checked with OpenSSL 3.5). Spring Boot services on JDK 25 offer it too. Postgres 16 is classical-only (a single `ssl_ecdh_curve`) until the Postgres 18 upgrade.
- **Not covered.** Certificates and signatures are still classical (ECDSA/RSA); that matters for live impersonation, not recorded traffic, and waits for public CAs. The hop from the customer's mail provider to the final recipient is outside the proxy. Message-level PQC encryption (S/MIME, OpenPGP) is roadmap item #81.

**Measured provider edges** (2026-12-07, OpenSSL 3.5.9 and the proxy's own `checkTls`, from a host without outbound port 25):

| Endpoint | Hybrid (X25519MLKEM768) | What it negotiates |
|---|---|---|
| `smtp.gmail.com:587` | yes | TLS 1.3, X25519MLKEM768 |
| `smtp-relay.gmail.com:587` | yes | TLS 1.3, X25519MLKEM768 (refuses EHLO `localhost` with 421) |
| `smtp.office365.com:587` | no (also no SecP256r1MLKEM768 / SecP384r1MLKEM1024) | TLS 1.3, secp384r1; no X25519 |
| `aspmx.l.google.com:25`, `<tenant>.mail.protection.outlook.com:25` | not measured | port 25 blocked here; run the relay check from the lean host |

The proxy's JDK (25.0.5) has one hybrid group, X25519MLKEM768. It lacks SecP256r1MLKEM768 and SecP384r1MLKEM1024, the NIST-curve hybrids that Microsoft, which avoids X25519, is likely to adopt first. Tracked in #87.

So for Google Workspace the proxy → provider hop can be required to be post-quantum today. For Microsoft 365 the submission endpoint can't, and the inbound MX (the usual smart host) must be checked before `requirePqcKeyExchange` is turned on.

Check a listener with OpenSSL 3.5+: `openssl s_client -starttls smtp -groups X25519MLKEM768 -connect mail.example.com:25` shows `Negotiated TLS1.3 group: X25519MLKEM768`.

## Internal TLS

Every hop between the platform's own services is encrypted on lean and kind (Phase 12, #76):

| Hop | How |
|---|---|
| smtp-proxy, management-api, quarantine-service → Postgres | Postgres serves TLS only (`hostnossl … reject`, TLS 1.3 minimum); JDBC uses `sslmode=verify-full`, the backup job `PGSSLMODE=verify-full` |
| smtp-proxy, quarantine-service, provisioning jobs → management-api; smtp-proxy, management-api → quarantine-service | Spring Boot serves HTTPS from an SSL bundle (`SERVER_SSL_BUNDLE=internal`); renewed certificates are picked up without a restart |
| smtp-proxy → ClamAV, Presidio | A ghostunnel sidecar terminates TLS in front of clamd (`:3311`) and the analyzer (`:3443`); the Services expose only those ports, and clamd listens on the pod's loopback only |
| Traefik (portal ingress) → management-api | HTTPS, verified by a `ServersTransport` against the internal CA |

cert-manager runs a namespace-local CA (`k8s/05-internal-ca.yaml`) and issues each service a 90-day ECDSA P-256 certificate, renewed 30 days before expiry. The CA's public certificate is published as `internal-ca-bundle` (ConfigMap and Secret); clients load it through `INTERNAL_CA_FILE` (Java services, which then trust it in addition to the system CAs), `sslrootcert` (JDBC) or `--cacert` (curl). The CA key stays in the Secret `internal-ca`, which no workload mounts.

What is still plain:
- The proxy's Prometheus endpoint (`:8080`, metrics only, no mail content).
- Presidio's own port `:3000` inside its pod, used by the kubelet probes; the Service doesn't expose it.
- dev-setup and `deploy/local` (Docker Compose, one machine).
- EKS: its platform services have no manifests in the repo yet (#22); the provisioner still points tenants at `http://` there.

## Related

- Mail is never relayed unscanned when a policy source is set but no policy loads: see [When no policy can be loaded](architecture.md#when-no-policy-can-be-loaded).
- Known gaps (webhook SSRF guard, AUTH throttling, rate limits) are tracked in [roadmap.md](roadmap.md#known-bugs-and-security-gaps).
