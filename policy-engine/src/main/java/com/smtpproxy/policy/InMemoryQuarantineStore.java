package com.smtpproxy.policy;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Default Phase 4 quarantine store: copies the message bytes into a process-local
 * directory and tracks metadata in a {@link ConcurrentHashMap}. Phase 5 replaces this
 * with the persistent quarantine-service backend.
 */
public class InMemoryQuarantineStore implements QuarantineStore {

    private static final Logger log = LoggerFactory.getLogger(InMemoryQuarantineStore.class);

    private final Path storageDir;
    private final ConcurrentMap<String, Entry> entries = new ConcurrentHashMap<>();

    public InMemoryQuarantineStore(Path storageDir) throws IOException {
        this.storageDir = storageDir;
        Files.createDirectories(storageDir);
    }

    @Override
    public String store(EmailEnvelope envelope, Path dataFile, List<ScanResult> scanResults,
                        PolicyRule matchedRule, Duration retention) throws IOException {
        String id = UUID.randomUUID().toString();
        Path target = storageDir.resolve(id + ".eml");
        Files.copy(dataFile, target, StandardCopyOption.REPLACE_EXISTING);
        entries.put(id, new Entry(envelope, target, scanResults, matchedRule, retention));
        log.info("[{}] Quarantined message id={} from={} rule={} stored={}",
                envelope.customerId(), id, envelope.sender(),
                matchedRule != null ? matchedRule.name() : "<none>", target);
        return id;
    }

    public Entry get(String id) {
        return entries.get(id);
    }

    public int size() {
        return entries.size();
    }

    /** The ids held, in no particular order. */
    public List<String> ids() {
        return List.copyOf(entries.keySet());
    }

    /** Forgets every entry (the stored files stay); for tests that share one store. */
    public void clear() {
        entries.clear();
    }

    /** {@code retention} is recorded for inspection only; this store never expires entries. */
    public record Entry(EmailEnvelope envelope, Path storedAt, List<ScanResult> scanResults,
                        PolicyRule matchedRule, Duration retention) {}
}
