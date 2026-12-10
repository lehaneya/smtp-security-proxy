package com.smtpproxy.management.smtpuser;

import org.springdoc.core.annotations.ParameterObject;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Content;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.web.SortAllowList;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PagedModel;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * SMTP AUTH users for a tenant's submission port. Passwords are stored as bcrypt hashes only.
 *
 * <ul>
 *   <li>Operator or the tenant's customer users: list (paged), create, reset password, delete.</li>
 *   <li>Operator or the tenant's own key: {@code GET …/credentials}, the usernames and hashes
 *       the tenant's smtp-proxy polls (ETag'd, like the policy) to check AUTH locally.</li>
 * </ul>
 *
 * <p>Leave {@code password} out on create or reset and the API generates one and returns it
 * once, with {@code Cache-Control: no-store}. A supplied password is never echoed back.
 */
@RestController
@RequestMapping("/api/v1/customers/{customerId}/smtp-users")
public class SmtpUserController {

    /** Letters, digits and {@code . _ @ + -}: covers plain names and email-style usernames. */
    static final Pattern USERNAME = Pattern.compile("^[A-Za-z0-9._@+-]{1,128}$");
    static final int MIN_PASSWORD_CHARS = 12;
    /** bcrypt ignores bytes past 72, so a longer password would be silently truncated. */
    static final int MAX_PASSWORD_BYTES = 72;

    public record CreateRequest(String username, String password) {}
    public record PasswordRequest(String password) {}

    /** {@code password} is set only when the API generated it. */
    public record CreatedView(String username, String password, Instant createdAt, Instant updatedAt) {}
    public record UserView(String username, Instant createdAt, Instant updatedAt) {
        static UserView from(SmtpUserEntity e) {
            return new UserView(e.getUsername(), e.getCreatedAt(), e.getUpdatedAt());
        }
    }
    public record CredentialView(String username, String passwordHash) {}

    private static final ObjectMapper JSON = new ObjectMapper();

    private final SmtpUserRepository repo;
    private final CustomerRepository customerRepo;
    private final AuditService audit;
    private final TransactionTemplate tx;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(10);
    private final SecureRandom random = new SecureRandom();

    public SmtpUserController(SmtpUserRepository repo, CustomerRepository customerRepo, AuditService audit,
                              PlatformTransactionManager txManager) {
        this.repo = repo;
        this.customerRepo = customerRepo;
        this.audit = audit;
        this.tx = new TransactionTemplate(txManager);
    }

    static final SortAllowList SORT = new SortAllowList(
            Map.of("username", "username", "createdAt", "createdAt", "updatedAt", "updatedAt"),
            Sort.by("username"),
            "username");

    /**
     * Paged ({@code ?page&size&sort}, default {@code username asc}). {@code q} filters on a
     * case-insensitive substring of the username.
     */
    @GetMapping
    public ResponseEntity<PagedModel<UserView>> list(@PathVariable String customerId,
                                                     @RequestParam(required = false) String q,
                                                     @ParameterObject Pageable pageable) {
        if (!customerRepo.existsById(customerId)) return ResponseEntity.notFound().build();
        Pageable p = SORT.apply(pageable);
        Page<SmtpUserEntity> page = q == null || q.isBlank()
                ? repo.findAll(p)
                : repo.findByUsernameContainingIgnoreCase(q.trim(), p);
        return ResponseEntity.ok(new PagedModel<>(page.map(UserView::from)));
    }

    @GetMapping("/credentials")
    public ResponseEntity<String> credentials(
            @PathVariable String customerId,
            @RequestHeader(value = HttpHeaders.IF_NONE_MATCH, required = false) String ifNoneMatch)
            throws JsonProcessingException {
        if (!customerRepo.existsById(customerId)) return ResponseEntity.notFound().build();
        String body = JSON.writeValueAsString(repo.findAllByOrderByUsernameAsc().stream()
                .map(u -> new CredentialView(u.getUsername(), u.getPasswordHash()))
                .toList());
        String etag = "\"" + sha256Hex(body) + "\"";
        if (etag.equals(ifNoneMatch)) {
            return ResponseEntity.status(HttpStatus.NOT_MODIFIED).eTag(etag).build();
        }
        return ResponseEntity.ok()
                .eTag(etag)
                .cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .body(body);
    }

    @ApiResponse(responseCode = "201", description = "Created; password is set only when it was generated (shown once)",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = CreatedView.class)))
    @PostMapping
    public ResponseEntity<?> create(@PathVariable String customerId, @RequestBody CreateRequest request) {
        if (!customerRepo.existsById(customerId)) return ResponseEntity.notFound().build();
        if (request == null || request.username() == null || !USERNAME.matcher(request.username()).matches()) {
            return badRequest("username must match " + USERNAME.pattern());
        }
        String problem = passwordProblem(request.password());
        if (problem != null) return badRequest(problem);
        if (repo.existsById(request.username())) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .contentType(MediaType.TEXT_PLAIN)
                    .body("SMTP user already exists: " + request.username());
        }
        String password = request.password() != null ? request.password() : generatePassword();
        String hash = encoder.encode(password);   // outside the transaction: bcrypt is slow
        SmtpUserEntity saved = tx.execute(s -> {
            SmtpUserEntity u = repo.save(new SmtpUserEntity(request.username(), hash, Instant.now()));
            audit.record(customerId, AuditAction.SMTP_USER_CREATE, u.getUsername(),
                    AuditService.details("passwordGenerated", request.password() == null));
            return u;
        });
        return ResponseEntity.status(HttpStatus.CREATED)
                .cacheControl(CacheControl.noStore())
                .body(new CreatedView(saved.getUsername(),
                        request.password() == null ? password : null,
                        saved.getCreatedAt(), saved.getUpdatedAt()));
    }

    @ApiResponse(responseCode = "200", description = "Reset; password is set only when it was generated (shown once)",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = CreatedView.class)))
    @PutMapping("/{username}/password")
    public ResponseEntity<?> resetPassword(@PathVariable String customerId, @PathVariable String username,
                                           @RequestBody(required = false) PasswordRequest request) {
        if (!customerRepo.existsById(customerId)) return ResponseEntity.notFound().build();
        SmtpUserEntity user = repo.findById(username).orElse(null);
        if (user == null) return ResponseEntity.notFound().build();
        String supplied = request != null ? request.password() : null;
        String problem = passwordProblem(supplied);
        if (problem != null) return badRequest(problem);
        String password = supplied != null ? supplied : generatePassword();
        user.setPasswordHash(encoder.encode(password), Instant.now());
        tx.executeWithoutResult(s -> {
            repo.save(user);
            audit.record(customerId, AuditAction.SMTP_USER_PASSWORD_RESET, username,
                    AuditService.details("passwordGenerated", supplied == null));
        });
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new CreatedView(user.getUsername(), supplied == null ? password : null,
                        user.getCreatedAt(), user.getUpdatedAt()));
    }

    @DeleteMapping("/{username}")
    public ResponseEntity<Void> delete(@PathVariable String customerId, @PathVariable String username) {
        if (!customerRepo.existsById(customerId)) return ResponseEntity.notFound().build();
        if (!repo.existsById(username)) return ResponseEntity.notFound().build();
        tx.executeWithoutResult(s -> {
            repo.deleteById(username);
            audit.record(customerId, AuditAction.SMTP_USER_DELETE, username, null);
        });
        return ResponseEntity.noContent().build();
    }

    /** @return why a supplied password is unacceptable, or {@code null}; {@code null} input means "generate". */
    static String passwordProblem(String password) {
        if (password == null) return null;
        if (password.length() < MIN_PASSWORD_CHARS) {
            return "password must be at least " + MIN_PASSWORD_CHARS + " characters";
        }
        if (password.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES) {
            return "password must be at most " + MAX_PASSWORD_BYTES + " bytes (bcrypt limit)";
        }
        return null;
    }

    /** 24 URL-safe characters (144 random bits). */
    private String generatePassword() {
        byte[] bytes = new byte[18];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static ResponseEntity<String> badRequest(String message) {
        return ResponseEntity.badRequest().contentType(MediaType.TEXT_PLAIN).body(message);
    }

    private static String sha256Hex(String s) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
