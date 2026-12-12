# Golden set (Phase 10a, 10c)

Labelled sample emails the AI gateway is evaluated against. A provider or model becomes the
default only after it meets `thresholds.yaml` on this set. Run with a real key (costs money):

    AI_PROVIDER=anthropic AI_MODEL=claude-sonnet-5-5 AI_ANTHROPIC_API_KEY=… \
      mvn -pl ai-gateway -am verify -Peval

Report: `ai-gateway/target/eval-report.md`.

- `context.yaml`: the tenant context every sample uses unless it sets its own `context`.
- `samples/*.yaml`: `direction`, `checks` (default: every category of the direction),
  `features` (what the proxy's deterministic pre-checks would report), `expected` (categories
  that must be found; empty for a false-positive control), `allowed` (defensible secondary
  categories, scored neither as a hit nor as a false positive; a control allows nothing) and the
  raw message in `eml`. Label `allowed` from the message, never from a model's output.

All names, domains and numbers are fictional (`example.com`, `.test`), except free-mail
providers (`gmail.com`, `outlook.com`), which the proxy's pre-checks recognise by name; the
mailbox names on them are made up.

`features` must be exactly what the proxy's pre-checks compute for the sample, with this
`context.yaml`, tenant domain `example.com` and trusted authserv-id `mx.example.com`;
`GoldenSetFeaturesTest` in scan-pipeline fails otherwise. After adding or changing a sample, print
the computed features with
`mvn -pl scan-pipeline -am test -Dtest=GoldenSetFeaturesTest -Dgolden.print=true -Dsurefire.failIfNoSpecifiedTests=false`.

The sender-history features (`firstContactWithRecipients`, `senderDomainFirstSeen`,
`replyToDomainFirstSeen`, `vendorPaymentDetails`) can't be computed from the message: a sample
states them as the history it assumes, and the test only checks their shape.
