package com.smtpproxy.management.quarantine;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Phase 9e: what a bulk release/delete records. */
class QuarantineBulkAuditTest {

    @Test
    void recordsTheIdsThatSucceededAndACountPerResult() {
        String body = """
                {"results":[
                  {"id":"11111111-1111-1111-1111-111111111111","result":"RELEASED","status":200},
                  {"id":"22222222-2222-2222-2222-222222222222","result":"NOT_HELD","status":409},
                  {"id":"33333333-3333-3333-3333-333333333333","result":"RELEASED","status":200},
                  {"id":"44444444-4444-4444-4444-444444444444","result":"NOT_FOUND","status":404}]}
                """;
        Map<String, Object> d = QuarantinePassThroughController.bulkDetails(body.getBytes(StandardCharsets.UTF_8));
        assertThat(d).containsEntry("ids", List.of("11111111-1111-1111-1111-111111111111",
                        "33333333-3333-3333-3333-333333333333"))
                .containsEntry("requested", 4)
                .containsEntry("results", Map.of("NOT_FOUND", 1, "NOT_HELD", 1, "RELEASED", 2));
    }

    @Test
    void nothingIsRecordedWhenNoMessageWasReleasedOrDeleted() {
        assertThat(QuarantinePassThroughController.bulkDetails(
                "{\"results\":[{\"id\":\"x\",\"result\":\"NOT_FOUND\"}]}".getBytes(StandardCharsets.UTF_8))).isNull();
        assertThat(QuarantinePassThroughController.bulkDetails("{\"results\":[]}".getBytes(StandardCharsets.UTF_8)))
                .isNull();
    }

    @Test
    void anUnreadableAnswerIsStillRecorded() {
        assertThat(QuarantinePassThroughController.bulkDetails("not json".getBytes(StandardCharsets.UTF_8)))
                .containsEntry("results", "unreadable");
        assertThat(QuarantinePassThroughController.bulkDetails(null)).containsEntry("results", "unreadable");
    }
}
