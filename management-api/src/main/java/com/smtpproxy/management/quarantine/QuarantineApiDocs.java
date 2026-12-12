package com.smtpproxy.management.quarantine;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * The shapes quarantine-service answers with, for the OpenAPI document only: the pass-through
 * returns quarantine-service's bytes unchanged and never builds these. They mirror
 * {@code QuarantineController}'s records there, so change both together.
 */
final class QuarantineApiDocs {

    private QuarantineApiDocs() {}

    enum Status { HELD, RELEASED, DELETED }

    @Schema(name = "QuarantineMessage")
    record Message(UUID id, String customerId, String sender,
                   @Schema(description = "Comma-separated") String recipients,
                   String subject, long sizeBytes, String matchedRule, Status status,
                   Instant receivedAt, Instant expiresAt,
                   @Schema(description = "TLS protocol of the connection the message arrived on; null for plain text") String tlsProtocol,
                   String tlsCipherSuite,
                   @Schema(description = "Key-exchange group, e.g. X25519MLKEM768; null when unknown") String tlsNamedGroup,
                   @Schema(description = "pqc (hybrid ML-KEM), classical or none") String tlsKexClass,
                   @Schema(description = "AI inspection findings (Phase 10); empty when none") List<AiFinding> aiFindings) {}

    @Schema(name = "QuarantineAiFinding")
    record AiFinding(@Schema(description = "e.g. BEC_PAYMENT_FRAUD") String category,
                     @Schema(description = "0 to 1") double confidence,
                     @Schema(description = "LOW, MEDIUM or HIGH") String severity,
                     @Schema(description = "Requested action and claimed identity; never quotes the message") String reason) {}

    @Schema(name = "PageMetadata")
    record PageMetadata(long size, long number, long totalElements, long totalPages) {}

    @Schema(name = "QuarantineMessagePage")
    record MessagePage(List<Message> content, PageMetadata page) {}

    @Schema(name = "QuarantineHeaderField")
    record HeaderField(String name, @Schema(description = "Unfolded; encoded words are not decoded") String value) {}

    @Schema(name = "QuarantineHeaders")
    record Headers(UUID id, List<HeaderField> headers,
                   @Schema(description = "The header section was too long to return whole") boolean truncated) {}

    @Schema(name = "QuarantineBulkRequest")
    record BulkRequest(@Schema(description = "1 to 100 message ids") List<UUID> ids) {}

    @Schema(name = "QuarantineBulkItemResult")
    record BulkItemResult(UUID id,
                          @Schema(description = "RELEASED, DELETED, NOT_FOUND, NOT_HELD, RELAY_FAILED, "
                                  + "POLICY_UNAVAILABLE or ERROR") String result,
                          @Schema(description = "What the single-message endpoint would have answered") int status,
                          String message) {}

    @Schema(name = "QuarantineBulkResponse")
    record BulkResponse(List<BulkItemResult> results) {}
}
