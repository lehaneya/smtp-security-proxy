package com.smtpproxy.quarantine.store;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import software.amazon.awssdk.core.async.AsyncRequestBody;
import software.amazon.awssdk.core.async.AsyncResponseTransformer;
import software.amazon.awssdk.services.s3.S3AsyncClient;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

import java.util.concurrent.CompletableFuture;

/**
 * Stores raw RFC 5322 message bytes in S3. Object keys are
 * {@code <customerId>/<messageId>.eml} so a single bucket can host multiple tenants
 * with prefix-scoped IAM policies.
 */
@Component
public class S3MessageStorage {

    private final S3AsyncClient s3;
    private final String bucket;

    public S3MessageStorage(S3AsyncClient s3,
                            @Value("${quarantine.s3.bucket}") String bucket) {
        this.s3 = s3;
        this.bucket = bucket;
    }

    public CompletableFuture<String> store(String customerId, String messageId, byte[] body) {
        String key = customerId + "/" + messageId + ".eml";
        PutObjectRequest req = PutObjectRequest.builder()
                .bucket(bucket)
                .key(key)
                .contentType("message/rfc822")
                .build();
        return s3.putObject(req, AsyncRequestBody.fromBytes(body))
                .thenApply(r -> key);
    }

    public CompletableFuture<byte[]> fetch(String storageKey) {
        GetObjectRequest req = GetObjectRequest.builder()
                .bucket(bucket)
                .key(storageKey)
                .build();
        return s3.getObject(req, AsyncResponseTransformer.toBytes())
                .thenApply(b -> b.asByteArray());
    }

    /**
     * The first {@code maxBytes} of the message (fewer if it is shorter), with a ranged GET so a
     * large message isn't downloaded to read its headers.
     */
    public CompletableFuture<byte[]> fetchPrefix(String storageKey, int maxBytes) {
        GetObjectRequest req = GetObjectRequest.builder()
                .bucket(bucket)
                .key(storageKey)
                .range("bytes=0-" + (maxBytes - 1))
                .build();
        return s3.getObject(req, AsyncResponseTransformer.toBytes())
                .thenApply(b -> b.asByteArray());
    }

    public CompletableFuture<Void> delete(String storageKey) {
        DeleteObjectRequest req = DeleteObjectRequest.builder()
                .bucket(bucket)
                .key(storageKey)
                .build();
        return s3.deleteObject(req).thenApply(r -> null);
    }
}
