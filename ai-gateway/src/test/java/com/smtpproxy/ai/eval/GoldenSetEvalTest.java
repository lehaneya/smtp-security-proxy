package com.smtpproxy.ai.eval;

import com.smtpproxy.ai.extract.MessageTextExtractor;
import com.smtpproxy.ai.llm.HttpLlmProvider;
import com.smtpproxy.ai.minimise.MessageMinimiser;
import com.smtpproxy.ai.minimise.PresidioRedactor;
import com.smtpproxy.ai.minimise.Redactor;
import com.smtpproxy.ai.llm.LlmException;
import com.smtpproxy.ai.llm.LlmFinding;
import com.smtpproxy.ai.llm.LlmInspectRequest;
import com.smtpproxy.ai.llm.LlmVerdict;
import com.smtpproxy.ai.prompt.PromptBuilder;
import com.smtpproxy.ai.routing.AiSettings;
import com.smtpproxy.ai.routing.ProviderRouter;
import com.smtpproxy.common.ai.AiCategory;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionException;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs the golden set against a real provider and fails below {@code thresholds.yaml}. Calls the
 * provider's API and costs money, so it runs only with {@code -Peval}. Configure with the
 * gateway's own variables: {@code AI_PROVIDER}, {@code AI_MODEL}, the provider's key and
 * optionally its base URL / {@code AI_ANTHROPIC_EFFORT}. {@code AI_PRESIDIO_URL} turns on PII
 * redaction as in production; {@code AI_MAX_INPUT_TOKENS} sets the token cap.
 */
@Tag("eval")
class GoldenSetEvalTest {

    /** The gateway's own default, read from application.yml so the two can't drift. */
    static String defaultEntities() throws java.io.IOException {
        try (var in = GoldenSetEvalTest.class.getResourceAsStream("/application.yml")) {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\$\\{AI_REDACT_ENTITIES:([^}]+)}")
                    .matcher(new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
            if (!m.find()) throw new IllegalStateException("AI_REDACT_ENTITIES default not found in application.yml");
            return m.group(1);
        }
    }

    static String env(String k, String dflt) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? dflt : v;
    }

    /** Every expected category found, and nothing outside expected + allowed. */
    static boolean ok(GoldenSet.Sample s, Set<AiCategory> predicted) {
        Set<AiCategory> permitted = EnumSet.copyOf(s.expected().isEmpty() ? EnumSet.noneOf(AiCategory.class) : s.expected());
        permitted.addAll(s.allowed());
        return predicted.containsAll(s.expected()) && permitted.containsAll(predicted);
    }

    @Test
    void goldenSetMeetsThresholds() throws Exception {
        AiSettings s = new AiSettings(env("AI_PROVIDER", "anthropic"), env("AI_MODEL", "claude-sonnet-5-5"),
                env("AI_ANTHROPIC_BASE_URL", "https://api.anthropic.com"), env("AI_ANTHROPIC_EFFORT", "low"),
                env("AI_GEMINI_BASE_URL", "https://generativelanguage.googleapis.com"),
                env("AI_OPENAI_BASE_URL", "https://api.openai.com/v1"),
                Integer.parseInt(env("AI_MAX_OUTPUT_TOKENS", "4096")),
                Integer.parseInt(env("AI_TIMEOUT_SECONDS", "30")), 1_048_576, 16_384, 50_000,
                Integer.parseInt(env("AI_MAX_INPUT_TOKENS", "8000")), AiSettings.Redaction.off(), null, "unused");
        ProviderRouter.Route route = new ProviderRouter(s, Map.of(), System::getenv, HttpLlmProvider.defaultClient())
                .defaultRoute();
        GoldenSet golden = GoldenSet.load();
        PromptBuilder prompts = new PromptBuilder();
        // The same minimisation the gateway applies. With AI_PRESIDIO_URL set the samples are
        // redacted as in production, so the eval also shows what redaction costs in recall.
        String presidio = env("AI_PRESIDIO_URL", "");
        Redactor redactor = presidio.isBlank() ? Redactor.NONE : new PresidioRedactor(presidio,
                PresidioRedactor.defaultClient(), Duration.ofSeconds(10),
                List.of(env("AI_REDACT_ENTITIES", defaultEntities()).split(",")),
                Double.parseDouble(env("AI_REDACT_SCORE_THRESHOLD", "0.4")));
        MessageMinimiser minimiser = new MessageMinimiser(new MessageTextExtractor(50_000), redactor,
                s.maxInputTokens());

        List<Scorer.Outcome> outcomes = new ArrayList<>();
        StringBuilder rows = new StringBuilder();
        long tokensIn = 0, tokensOut = 0, cacheRead = 0, totalMs = 0;
        for (GoldenSet.Sample sample : golden.samples()) {
            var prompt = prompts.build(sample.direction(), sample.checks(), sample.context(), sample.features(),
                    minimiser.minimise(sample.eml(), null).email());
            long start = System.nanoTime();
            Set<AiCategory> predicted = EnumSet.noneOf(AiCategory.class);
            String error = null;
            String detail = "";
            try {
                LlmVerdict v = route.provider().inspect(new LlmInspectRequest(route.model(), prompt, sample.checks(),
                        Duration.ofSeconds(s.timeoutSeconds()))).join();
                for (LlmFinding f : v.findings()) {
                    if (f.confidence() >= golden.thresholds().minConfidence()) predicted.add(f.category());
                }
                detail = v.findings().stream().map(f -> f.category() + " " + Scorer.fmt(f.confidence())
                        + " — " + f.reason()).collect(Collectors.joining("<br>"));
                tokensIn += v.usage().inputTokens();
                tokensOut += v.usage().outputTokens();
                cacheRead += v.usage().cacheReadTokens();
            } catch (CompletionException e) {
                error = e.getCause() instanceof LlmException le ? le.kind() + ": " + le.getMessage() : String.valueOf(e);
                detail = error;
            }
            long ms = (System.nanoTime() - start) / 1_000_000;
            totalMs += ms;
            outcomes.add(new Scorer.Outcome(sample.id(), sample.expected(), sample.allowed(), predicted, error));
            rows.append("| ").append(sample.id()).append(" | ").append(sample.expected()).append(" | ")
                    .append(sample.allowed().isEmpty() ? "" : sample.allowed().toString()).append(" | ")
                    .append(predicted).append(" | ").append(ok(sample, predicted) ? "✓" : "✗")
                    .append(" | ").append(ms).append(" | ").append(detail.replace("|", "\\|")).append(" |\n");
        }

        Scorer.Report report = Scorer.score(outcomes, golden.thresholds());
        StringBuilder md = new StringBuilder();
        md.append("# Golden-set eval: ").append(route.provider().name()).append(" / ").append(route.model()).append("\n\n");
        md.append("PII redaction: ").append(presidio.isBlank() ? "off (AI_PRESIDIO_URL unset)" : "on, " + presidio)
                .append("\n\n");
        md.append(report.passed() ? "**PASS**" : "**FAIL**").append(" — ").append(golden.samples().size())
                .append(" samples, finding threshold ≥ ").append(golden.thresholds().minConfidence()).append("\n\n");
        md.append("| Category | TP | FP | FN | Precision | Recall | Required P / R |\n|---|---|---|---|---|---|---|\n");
        report.perCategory().forEach((cat, c) -> md.append("| ").append(cat).append(" | ").append(c.tp()).append(" | ")
                .append(c.fp()).append(" | ").append(c.fn()).append(" | ").append(Scorer.fmt(c.precision()))
                .append(" | ").append(Scorer.fmt(c.recall())).append(" | ")
                .append(golden.thresholds().categories().get(cat).precision()).append(" / ")
                .append(golden.thresholds().categories().get(cat).recall()).append(" |\n"));
        md.append("\nFalse-positive controls flagged: ").append(report.falsePositiveControls()).append("\n");
        md.append("Errors: ").append(report.errors()).append("\n");
        md.append("Tokens: in ").append(tokensIn).append(" (cache read ").append(cacheRead).append("), out ")
                .append(tokensOut).append("; mean latency ").append(totalMs / Math.max(1, golden.samples().size()))
                .append(" ms\n\n");
        if (!report.failures().isEmpty()) {
            md.append("## Failures\n\n");
            report.failures().forEach(f -> md.append("- ").append(f).append('\n'));
            md.append('\n');
        }
        md.append("## Samples\n\n| Sample | Expected | Allowed | Predicted | | ms | Findings |\n|---|---|---|---|---|---|---|\n")
                .append(rows);
        Path out = Path.of("target", "eval-report.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, md);
        System.out.println(md);

        assertThat(report.failures()).as("golden-set thresholds (see " + out.toAbsolutePath() + ")").isEmpty();
    }
}
