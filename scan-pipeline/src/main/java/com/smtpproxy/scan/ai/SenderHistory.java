package com.smtpproxy.scan.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import org.apache.james.mime4j.dom.address.Mailbox;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Sender-relationship history for the BEC checks (#96), kept per tenant by the management API
 * ({@code /api/v1/customers/{id}/sender-history}) and reached with the tenant's own key.
 *
 * <ul>
 *   <li>Before the model call, {@link #lookup} asks whether the From address has exchanged mail
 *       with these recipients before, whether the sender's and Reply-To's domains are new to the
 *       tenant, and whether a known vendor's payment details differ from the ones it sent before.
 *       The answers become {@code features}. A slow or failed lookup adds none.</li>
 *   <li>{@link #remember} holds what a message would add to the history; {@link #finished}
 *       records it only when the message was delivered. A message that was quarantined, rejected
 *       or deferred is never recorded, so an attacker's first attempt doesn't make the second
 *       one look familiar.</li>
 * </ul>
 *
 * <p>What is sent and stored: addresses and domains of correspondents, and payment-detail
 * fingerprints ({@link PaymentDetails}: kind, country, last four characters). Never message text.
 * Free-mail domains are never recorded as domains (everyone writes from gmail.com).
 */
public class SenderHistory {

    private static final Logger log = LoggerFactory.getLogger(SenderHistory.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String POLICIES_PATH = "/api/v1/policies/";

    /** Feature keys, as the model sees them. */
    public static final String FIRST_CONTACT = "firstContactWithRecipients";
    public static final String SENDER_DOMAIN_FIRST_SEEN = "senderDomainFirstSeen";
    public static final String REPLY_TO_DOMAIN_FIRST_SEEN = "replyToDomainFirstSeen";
    public static final String VENDOR_PAYMENT = "vendorPaymentDetails";

    /** Addresses per side of one observation. */
    static final int MAX_ADDRESSES = 50;
    /** Pending observations kept for messages still in flight; more are not recorded. */
    static final int MAX_PENDING = 10_000;
    private static final Duration PENDING_TTL = Duration.ofMinutes(10);

    /** An inbound message's question: who wrote, to whom, and what payment details it carries. */
    public record Lookup(String sender, List<String> recipients, String senderDomain, String replyToDomain,
                         String vendor, List<String> payment) {}

    /**
     * What a delivered message adds: each external address has now corresponded with each internal
     * one; the domains are known; a known vendor sent these payment details.
     */
    public record Observation(List<String> external, List<String> internal, List<String> domains,
                              String vendor, List<String> payment) {}

    /** Both for one message; either may be null (nothing to ask, nothing to record). */
    public record Facts(Lookup lookup, Observation observation) {
        static final Facts NONE = new Facts(null, null);
    }

    private record Pending(String tenant, Observation observation, long createdNanos) {}

    private final URI baseUrl;
    private final String apiKey;
    private final HttpClient httpClient;
    private final Map<Path, Pending> pending = new ConcurrentHashMap<>();

    public SenderHistory(URI baseUrl, String apiKey, HttpClient httpClient) {
        this.baseUrl = baseUrl;
        this.apiKey = apiKey == null ? "" : apiKey;
        this.httpClient = httpClient;
    }

    /**
     * From {@code SMTP_POLICY_API_URL} ({@code <base>/api/v1/policies/<customerId>}); null when it
     * isn't of that form (the policy comes from a file, so there is no management API to keep it).
     */
    public static SenderHistory fromPolicyApiUrl(String policyApiUrl, String apiKey) {
        URI url = urlFor(policyApiUrl);
        return url == null ? null : new SenderHistory(url, apiKey,
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build());
    }

    static URI urlFor(String policyApiUrl) {
        if (policyApiUrl == null) return null;
        int i = policyApiUrl.indexOf(POLICIES_PATH);
        if (i < 0) return null;
        String customerId = policyApiUrl.substring(i + POLICIES_PATH.length()).replaceAll("/+$", "");
        if (customerId.isEmpty() || customerId.contains("/")) return null;
        return URI.create(policyApiUrl.substring(0, i) + "/api/v1/customers/" + customerId + "/sender-history");
    }

    // ---- What a message tells us ----

    /**
     * @param resembledVendor the known vendor the sender's domain is a lookalike of, or null; its
     *                        history is what the payment details are compared with
     */
    public static Facts facts(MessageView view, EmailEnvelope envelope, CustomerPolicy.BecContext bec,
                              CustomerPolicy.DomainsConfig domains, String resembledVendor) {
        boolean domainsKnown = domains != null && !(domains.inbound().isEmpty() && domains.outbound().isEmpty());
        if (!domainsKnown) return Facts.NONE;   // can't tell external from internal
        if (envelope.direction() == MailDirection.INBOUND) {
            Mailbox from = view.from();
            if (from == null) return Facts.NONE;
            String sender = from.getAddress().toLowerCase(Locale.ROOT);
            if (domains.owns(sender)) return Facts.NONE;   // internal mail arriving on :25
            List<String> internal = cap(envelope.recipients().stream()
                    .map(r -> r.toLowerCase(Locale.ROOT)).filter(domains::owns).distinct().toList());
            if (internal.isEmpty()) return Facts.NONE;
            String fromDomain = BecPreChecks.domainOf(sender);
            String senderDomain = BecPreChecks.isFreeMail(fromDomain) ? null : fromDomain;
            String replyToDomain = null;
            Mailbox replyTo = view.replyTo();
            if (replyTo != null) {
                String d = BecPreChecks.domainOf(replyTo.getAddress().toLowerCase(Locale.ROOT));
                if (d != null && !d.equals(fromDomain) && !BecPreChecks.isFreeMail(d) && !domains.owns("x@" + d)) {
                    replyToDomain = d;
                }
            }
            String vendor = knownVendor(fromDomain, bec.knownVendors());
            String compareVendor = vendor != null ? vendor : resembledVendor;
            List<String> payment = compareVendor != null
                    ? PaymentDetails.fingerprints(view.subject() + "\n" + view.bodyText()) : List.of();
            List<String> seenDomains = new ArrayList<>();
            if (senderDomain != null) seenDomains.add(senderDomain);
            if (replyToDomain != null) seenDomains.add(replyToDomain);
            return new Facts(
                    new Lookup(sender, internal, senderDomain, replyToDomain, compareVendor, payment),
                    new Observation(List.of(sender), internal, seenDomains, vendor,
                            vendor != null ? payment : List.of()));
        }
        if (envelope.direction() == MailDirection.OUTBOUND) {
            String sender = envelope.sender() == null ? "" : envelope.sender().toLowerCase(Locale.ROOT);
            if (!domains.owns(sender)) return Facts.NONE;
            List<String> external = cap(envelope.recipients().stream()
                    .map(r -> r.toLowerCase(Locale.ROOT)).filter(r -> !domains.owns(r)).distinct().toList());
            if (external.isEmpty()) return Facts.NONE;
            LinkedHashSet<String> seenDomains = new LinkedHashSet<>();
            for (String r : external) {
                String d = BecPreChecks.domainOf(r);
                if (d != null && !BecPreChecks.isFreeMail(d)) seenDomains.add(d);
            }
            return new Facts(null, new Observation(external, List.of(sender), List.copyOf(seenDomains), null, List.of()));
        }
        return Facts.NONE;
    }

    private static List<String> cap(List<String> list) {
        return list.size() > MAX_ADDRESSES ? list.subList(0, MAX_ADDRESSES) : list;
    }

    private static String knownVendor(String domain, List<String> vendors) {
        if (domain == null) return null;
        for (String v : vendors) {
            if (domain.equals(v) || domain.endsWith("." + v)) return v;
        }
        return null;
    }

    // ---- Lookup ----

    /** The history's answer as features; empty when the lookup fails or takes longer than {@code timeout}. */
    public Map<String, Object> lookup(String tenant, Lookup q, Duration timeout) {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/lookup"))
                    .timeout(timeout)
                    .header("Content-Type", "application/json")
                    .header("X-API-Key", apiKey)
                    .POST(HttpRequest.BodyPublishers.ofString(MAPPER.writeValueAsString(q)))
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                log.warn("[{}] Sender history lookup: HTTP {}", tenant, resp.statusCode());
                return Map.of();
            }
            return features(MAPPER.readTree(resp.body()), q);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Map.of();
        } catch (Exception e) {
            log.warn("[{}] Sender history lookup failed: {}", tenant, e.getClass().getSimpleName());
            return Map.of();
        }
    }

    /**
     * While the history is still learning (its first days), "never seen" is unknown and left out;
     * "seen before" is always reported.
     */
    static Map<String, Object> features(JsonNode r, Lookup q) {
        Map<String, Object> f = new LinkedHashMap<>();
        boolean learning = r.path("learning").asBoolean(true);
        putSeen(f, FIRST_CONTACT, r.path("contactKnown"), learning);
        if (q.senderDomain() != null) putSeen(f, SENDER_DOMAIN_FIRST_SEEN, r.path("senderDomainKnown"), learning);
        if (q.replyToDomain() != null) putSeen(f, REPLY_TO_DOMAIN_FIRST_SEEN, r.path("replyToDomainKnown"), learning);
        String vp = r.path("vendorPayment").asText("");
        if (q.vendor() != null && (vp.equals("CHANGED") || vp.equals("KNOWN"))) {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("vendor", q.vendor());
            v.put("status", vp);
            f.put(VENDOR_PAYMENT, v);
        }
        return f;
    }

    private static void putSeen(Map<String, Object> f, String key, JsonNode known, boolean learning) {
        if (!known.isBoolean()) return;
        if (known.booleanValue()) f.put(key, false);
        else if (!learning) f.put(key, true);
    }

    // ---- Recording ----

    /** Holds what the message would add, until {@link #finished} says whether it was delivered. */
    public void remember(Path dataFile, String tenant, Observation observation) {
        if (dataFile == null || observation == null) return;
        long now = System.nanoTime();
        if (pending.size() >= MAX_PENDING) {
            pending.values().removeIf(p -> now - p.createdNanos() > PENDING_TTL.toNanos());
            if (pending.size() >= MAX_PENDING) {
                log.warn("[{}] Sender history: {} messages in flight, not recording this one", tenant, pending.size());
                return;
            }
        }
        pending.put(dataFile, new Pending(tenant, observation, now));
    }

    /** Records the held observation if the message was delivered; forgets it either way. Never blocks. */
    public void finished(Path dataFile, boolean delivered) {
        if (dataFile == null) return;
        Pending p = pending.remove(dataFile);
        if (p == null || !delivered) return;
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/observations"))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json")
                    .header("X-API-Key", apiKey)
                    .POST(HttpRequest.BodyPublishers.ofString(MAPPER.writeValueAsString(p.observation())))
                    .build();
            httpClient.sendAsync(req, HttpResponse.BodyHandlers.discarding()).whenComplete((resp, err) -> {
                if (err != null) {
                    log.warn("[{}] Sender history not recorded: {}", p.tenant(), err.getClass().getSimpleName());
                } else if (resp.statusCode() >= 300) {
                    log.warn("[{}] Sender history not recorded: HTTP {}", p.tenant(), resp.statusCode());
                }
            });
        } catch (Exception e) {
            log.warn("[{}] Sender history not recorded: {}", p.tenant(), e.getClass().getSimpleName());
        }
    }

    /** Messages waiting for {@link #finished}; for tests. */
    int pendingCount() {
        return pending.size();
    }

    @Override
    public String toString() {
        return "SenderHistory[" + baseUrl + "]";
    }
}
