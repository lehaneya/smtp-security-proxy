package com.smtpproxy.quarantine.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AiFindingViewTest {

    @Test
    void readsAiFindingsFromTheProxysScanResultJson() throws Exception {
        // The same serialisation the proxy's HttpQuarantineStore sends.
        String json = new ObjectMapper().writeValueAsString(List.<ScanResult>of(
                new ScanResult.Clean("clamav"),
                new ScanResult.PiiDetected("presidio", List.of("IBAN_CODE"), 0.9),
                new ScanResult.AiFinding("ai", List.of(new ScanResult.AiFinding.Finding(
                        AiCategory.BEC_PAYMENT_FRAUD, 0.91, AiSeverity.HIGH,
                        "Bank detail change; sender claims to be Acme Supplies")))));

        assertThat(QuarantineController.AiFindingView.fromScanResults(json)).containsExactly(
                new QuarantineController.AiFindingView("BEC_PAYMENT_FRAUD", 0.91, "HIGH",
                        "Bank detail change; sender claims to be Acme Supplies"));
    }

    @Test
    void emptyOrUnreadableGivesNoFindings() {
        assertThat(QuarantineController.AiFindingView.fromScanResults("[]")).isEmpty();
        assertThat(QuarantineController.AiFindingView.fromScanResults(null)).isEmpty();
        assertThat(QuarantineController.AiFindingView.fromScanResults("{not json")).isEmpty();
    }
}
