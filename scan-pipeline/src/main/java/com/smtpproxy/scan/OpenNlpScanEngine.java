package com.smtpproxy.scan;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import opennlp.tools.namefind.NameFinderME;
import opennlp.tools.namefind.TokenNameFinderModel;
import opennlp.tools.tokenize.SimpleTokenizer;
import opennlp.tools.util.Span;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

/**
 * Scan engine that uses Apache OpenNLP Named Entity Recognition (NER) to detect
 * person names and other sensitive entities in email text.
 *
 * <p>Loads one or more pre-trained NER models (e.g. {@code en-ner-person.bin}).
 * The model files are provided via constructor — in production they are mounted
 * as ConfigMap/Secret volumes; in tests they can be classpath resources.
 *
 * <p>Thread-safety: {@link NameFinderME} is NOT thread-safe, so each scan call
 * creates a new instance from the shared (thread-safe) {@link TokenNameFinderModel}.
 */
public class OpenNlpScanEngine implements ScanEngine {

    private static final Logger log = LoggerFactory.getLogger(OpenNlpScanEngine.class);
    private static final String ENGINE_NAME = "opennlp";

    private final List<TokenNameFinderModel> models;
    private final ExecutorService executor;

    /**
     * @param modelPaths paths to OpenNLP NER model files (.bin)
     * @param executor   virtual thread executor for async scan
     */
    public OpenNlpScanEngine(List<Path> modelPaths, ExecutorService executor) {
        this.models = loadModels(modelPaths);
        this.executor = executor;
    }

    /**
     * Constructor that accepts pre-loaded models (for testing).
     */
    public OpenNlpScanEngine(ExecutorService executor, TokenNameFinderModel... preloadedModels) {
        this.models = List.of(preloadedModels);
        this.executor = executor;
    }

    @Override
    public String engineName() {
        return ENGINE_NAME;
    }

    @Override
    public CompletableFuture<ScanResult> scan(ScanRequest request) {
        return CompletableFuture.supplyAsync(() -> doScan(request), executor);
    }

    private ScanResult doScan(ScanRequest request) {
        if (models.isEmpty()) {
            log.debug("[{}] OpenNLP: no models loaded, skipping", request.envelope().customerId());
            return new ScanResult.Clean(ENGINE_NAME);
        }

        try {
            String text = readText(request);
            if (text.isBlank()) {
                return new ScanResult.Clean(ENGINE_NAME);
            }

            String[] tokens = SimpleTokenizer.INSTANCE.tokenize(text);
            List<String> entityTypes = new ArrayList<>();
            double maxProb = 0.0;

            for (TokenNameFinderModel model : models) {
                NameFinderME finder = new NameFinderME(model);
                Span[] spans = finder.find(tokens);
                double[] probs = finder.probs(spans);

                for (int i = 0; i < spans.length; i++) {
                    entityTypes.add(spans[i].getType());
                    maxProb = Math.max(maxProb, probs[i]);
                }
                finder.clearAdaptiveData();
            }

            if (entityTypes.isEmpty()) {
                log.debug("[{}] OpenNLP: no entities found", request.envelope().customerId());
                return new ScanResult.Clean(ENGINE_NAME);
            }

            log.info("[{}] OpenNLP: detected {} entities (maxProb={})",
                    request.envelope().customerId(), entityTypes.size(), maxProb);
            return new ScanResult.PiiDetected(ENGINE_NAME, entityTypes, maxProb);
        } catch (Exception e) {
            log.error("[{}] OpenNLP scan failed: {}", request.envelope().customerId(), e.getMessage());
            return new ScanResult.EngineFailed(ENGINE_NAME, "Scan engine error: " + e.getMessage());
        }
    }

    private static String readText(ScanRequest request) throws Exception {
        try (InputStream is = request.openDataStream()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static List<TokenNameFinderModel> loadModels(List<Path> paths) {
        List<TokenNameFinderModel> loaded = new ArrayList<>();
        for (Path path : paths) {
            try (InputStream is = Files.newInputStream(path)) {
                loaded.add(new TokenNameFinderModel(is));
                log.info("Loaded OpenNLP model: {}", path.getFileName());
            } catch (Exception e) {
                log.warn("Failed to load OpenNLP model {}: {}", path, e.getMessage());
            }
        }
        return List.copyOf(loaded);
    }
}
