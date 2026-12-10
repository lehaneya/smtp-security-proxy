I want to write a Java based email proxy server that scans emails for viruses and DLP

Java's performance concern for network servers largely disappeared with NIO (non-blocking I/O) and virtual threads (Java 21+). Production email security gateways — including CipherMail, which is Java-based — handle enterprise-level mail volumes with ease. The JVM's JIT compilation means throughput approaches native code for sustained workloads. Virtual threads in Java 21 allow you to spawn a thread per connection with minimal overhead, removing the old thread-pool bottleneck entirely.

My Recommended Architecture but please ask questions and provide your input.
The cleanest approach is a SMTP proxy that listens on one port, intercepts the message, scans it, then relays it forward.

[Mail Client / MTA]  →  [Your Java Proxy :25]  →  [Scan Pipeline]  →  [Upstream MTA]

Core SMTP Server Layer
Library Use Case Notes:
SubEthaSMTP but it is old and may not perform well
Netty (with SMTP codec) High-performance NIO event loop Best for raw throughput; handles thousands of concurrent connections
Apache James Full mail server platform (SMTP + IMAP + POP3) Modular, enterprise-grade, but heavy

For a proxy specifically, Netty SMTP or SubEthaSMTP is the right picks. SubEthaSMTP exposes a MessageHandler interface where you receive each email as a stream — the perfect insertion point for scanning but might be slow so im leaning towards Netty (with SMTP codec). what would you advise?James would be nice but may be overkill, if james is easier to implment and maintain then do you think James could be a good choice?

Virus Scanning
The standard approach is to delegate to ClamAV over its UNIX socket/TCP protocol (INSTREAM command) from Java. This keeps virus signatures updated independently and avoids embedding a full AV engine in your JVM process. Libraries like clamav4j wrap this. Apache Tika can detect malicious file types and parse MIME structures before handing off to ClamAV.

DLP / Data Protection Scanning
Presidio in the docker — pre-built detectors for PII (Personally Identifiable Information) , PHI (Protected Health Information), credentials, financial data; scans text and files.

Custom regex/NLP pipeline — use Apache OpenNLP to classify content against your own policy rules and allow customer defined rules.

Key DLP actions to implement: block, quarantine, encrypt, or tag-and-forward based on policy matches

Performance Tips
Use virtual threads (Executors.newVirtualThreadPerTaskExecutor()) in Java 21+ to handle connection-per-thread without OS thread overhead

Stream email content through your scan pipeline rather than buffering entire messages in memory — critical for large attachments

Use a connection pool to the upstream MTA relay (e.g., Simple Java Mail's batch module) to avoid repeated TCP handshakes

Run ClamAV scanning asynchronously via CompletableFuture so DLP and AV checks run in parallel

Security Watchouts
Be aware of two critical 2025 CVEs in this space: CVE-2025-59419 in Netty allows SMTP command injection via CRLF in recipient addresses, and CVE-2025-7962 in Jakarta Mail (version 2.0.2) allows command injection via crafted character sequences. Pin to patched versions and validate all SMTP envelope parameters before relaying.


Multi-tenancy (added 2026-05)
Database isolation is schema-per-tenant on a single shared RDS Postgres instance, configured via Hibernate `MultiTenancyStrategy=SCHEMA`. Each customer gets their own schema named `tenant_<customerId>`; the cross-tenant `customers` registry lives in `public`. The `TenantFilter` servlet filter populates a `TenantContext` (ThreadLocal) from the path variable, which Hibernate's `CurrentTenantIdentifierResolver` reads to switch `search_path` per query. Per-tenant Flyway migrations run on app startup against every existing schema. customerId regex: `^[a-z][a-z0-9_]{1,62}$` (Postgres identifier rules, no hyphens). Chosen over Row-Level Security after costing the difference: schema-per-tenant adds ~$57/month at Scale tier (~0.8% of total bill) and gives a loud failure mode (table-not-found) on tenant-context bugs vs. RLS's silent cross-tenant leakage. Cleanup: `DROP SCHEMA tenant_<id> CASCADE` is one statement.

