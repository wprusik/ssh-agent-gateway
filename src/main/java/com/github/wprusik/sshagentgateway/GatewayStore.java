package com.github.wprusik.sshagentgateway;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.stereotype.Repository;
import org.springframework.web.server.ResponseStatusException;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteDataSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.springframework.http.HttpStatus.NOT_FOUND;

@Repository
public class GatewayStore {
    static final int AUDIT_PAGE_SIZE = 100;
    static final int AUDIT_LIMIT = 100_000;
    private static final byte[] KEY_CHECK = "ssh-agent-gateway-v1".getBytes(StandardCharsets.UTF_8);
    private final Vault vault;
    private final JdbcClient db;
    private final SecureRandom random = new SecureRandom();

    GatewayStore(Vault vault, @Value("${gateway.database}") String database) throws IOException {
        this.vault = vault;
        Path file = Path.of(database).toAbsolutePath().normalize();
        Files.createDirectories(file.getParent());
        SQLiteConfig config = new SQLiteConfig();
        config.enforceForeignKeys(true);
        config.setBusyTimeout(5000);
        config.setJournalMode(SQLiteConfig.JournalMode.WAL);
        config.setSynchronous(SQLiteConfig.SynchronousMode.FULL);
        config.setPragma(SQLiteConfig.Pragma.SECURE_DELETE, "true");
        SQLiteDataSource source = new SQLiteDataSource(config);
        source.setUrl("jdbc:sqlite:" + file);
        new ResourceDatabasePopulator(new ClassPathResource("schema.sql")).execute(source);
        db = JdbcClient.create(source);
        db.sql("INSERT OR IGNORE INTO vault_check VALUES (1, ?)").param(vault.seal(KEY_CHECK, "check")).update();
        byte[] check = db.sql("SELECT payload FROM vault_check WHERE id = 1").query(byte[].class).single();
        if (!MessageDigest.isEqual(KEY_CHECK, vault.open(check, "check"))) {
            throw new IllegalStateException("Klucz sejfu nie pasuje do bazy");
        }
        if (db.sql("SELECT name FROM pragma_table_info('audit') WHERE name = 'command_snapshot'")
                .query(String.class).optional().isEmpty()) {
            db.sql("ALTER TABLE audit ADD COLUMN command_snapshot BLOB").update();
        }
        db.sql("""
                CREATE TRIGGER IF NOT EXISTS audit_retention AFTER INSERT ON audit
                BEGIN
                    DELETE FROM audit WHERE id <= NEW.id - %d;
                END
                """.formatted(AUDIT_LIMIT)).update();
    }

    public record Host(String id, String name, String address, int port, String username, String fingerprint,
                       String authType) {
        String context() {
            return String.join("|", "host", id, address, Integer.toString(port), username, fingerprint, authType);
        }
    }

    public record Named(String id, String name) {}
    public record Action(String id, String profileId, String name, String kind, String hostName, String command,
                         String remotePath, String fileName) {}
    public record OfferedAction(String id, String name, String kind, String host) {}
    public record Token(String id, String profileId, String name, String profileName) {}
    public record TokenRow(String id, String name, String profileName, String expires, String state) {}
    public record AuditRow(String time, String profileName, String tokenName, String actionName, String status,
                           String command) {}
    record Work(String id, String name, String kind, String command, String remotePath, String fileId,
                byte[] file, Host host, byte[] credential, byte[] passphrase) {}

    long loginBlockUntil(String address) {
        return db.sql("SELECT blocked_until FROM login_attempts WHERE address = ?")
                .param(address).query(Long.class).optional().orElse(0L);
    }

    long recordLoginFailure(String address, long now, int limit, long blockUntil) {
        return db.sql("""
                INSERT INTO login_attempts (address, failures, blocked_until) VALUES (:address, 1, 0)
                ON CONFLICT(address) DO UPDATE SET
                    failures = CASE WHEN blocked_until = 0 THEN failures + 1 ELSE 1 END,
                    blocked_until = CASE WHEN blocked_until = 0 AND failures + 1 >= :limit THEN :until ELSE 0 END
                WHERE blocked_until <= :now
                RETURNING blocked_until
                """).param("address", address).param("now", now).param("limit", limit).param("until", blockUntil)
                .query(Long.class).optional().orElseGet(() -> loginBlockUntil(address));
    }

    void clearLoginFailures(String address) {
        db.sql("DELETE FROM login_attempts WHERE address = ? AND blocked_until <= ?")
                .param(address).param(now()).update();
    }

    List<Host> hosts() {
        return db.sql("SELECT id, name, address, port, username, fingerprint, auth_type FROM hosts ORDER BY name")
                .query(Host.class).list();
    }

    Optional<Host> host(String id) {
        return db.sql("SELECT id, name, address, port, username, fingerprint, auth_type FROM hosts WHERE id = ?")
                .param(id).query(Host.class).optional();
    }

    void createHost(Host host, String credential, String passphrase) {
        db.sql("""
                INSERT INTO hosts (id, name, address, port, username, fingerprint, auth_type, credential, passphrase)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """).param(host.id()).param(host.name()).param(host.address()).param(host.port()).param(host.username())
                .param(host.fingerprint()).param(host.authType()).param(sealText(credential, host.context() + "|credential"))
                .param(passphrase.isEmpty() ? null : sealText(passphrase, host.context() + "|passphrase")).update();
    }

    void rotateHost(Host host, String credential, String passphrase) {
        requireUpdated(db.sql("UPDATE hosts SET credential = ?, passphrase = ? WHERE id = ?")
                .param(sealText(credential, host.context() + "|credential"))
                .param(passphrase.isEmpty() ? null : sealText(passphrase, host.context() + "|passphrase"))
                .param(host.id()).update());
    }

    List<Named> files() {
        return db.sql("SELECT id, name FROM files ORDER BY name").query(Named.class).list();
    }

    void saveFile(String id, String name, byte[] content) {
        try {
            if (id.isEmpty()) {
                String newId = newId();
                db.sql("INSERT INTO files VALUES (?, ?, ?)").param(newId).param(name)
                        .param(vault.seal(content, "file|" + newId)).update();
                return;
            }
            requireUpdated(db.sql("UPDATE files SET payload = ? WHERE id = ?")
                    .param(vault.seal(content, "file|" + id)).param(id).update());
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    List<Named> profiles() {
        return db.sql("SELECT id, name FROM profiles ORDER BY name").query(Named.class).list();
    }

    void createProfile(String name) {
        db.sql("INSERT INTO profiles VALUES (?, ?)").param(newId()).param(name).update();
    }

    void renameProfile(String id, String name) {
        requireUpdated(db.sql("UPDATE profiles SET name = ? WHERE id = ?").param(name).param(id).update());
    }

    List<Action> actions() {
        return db.sql("""
                SELECT a.id, a.profile_id, a.name, a.kind, h.name AS host_name,
                       a.command, a.remote_path, f.name AS file_name
                FROM actions a JOIN hosts h ON h.id = a.host_id LEFT JOIN files f ON f.id = a.file_id
                ORDER BY a.name
                """).query(Action.class).list();
    }

    void createAction(String profileId, String hostId, String name, String kind, String command,
                      String fileId, String remotePath) {
        db.sql("INSERT INTO actions VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
                .param(newId()).param(profileId).param(hostId).param(name).param(kind).param(command)
                .param(fileId).param(remotePath).update();
    }

    String issueToken(String profileId, String name, int hours) {
        byte[] entropy = new byte[32];
        random.nextBytes(entropy);
        String raw = "sag_" + Base64.getUrlEncoder().withoutPadding().encodeToString(entropy);
        Arrays.fill(entropy, (byte) 0);
        db.sql("INSERT INTO tokens (id, profile_id, name, digest, expires_at) VALUES (?, ?, ?, ?, ?)")
                .param(newId()).param(profileId).param(name).param(digest(raw))
                .param(Instant.now().plusSeconds(hours * 3600L).getEpochSecond()).update();
        return raw;
    }

    void revokeToken(String id) {
        db.sql("UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
                .param(now()).param(id).update();
    }

    List<TokenRow> tokens() {
        return db.sql("""
                SELECT t.id, t.name, p.name AS profile_name, datetime(t.expires_at, 'unixepoch') AS expires,
                    CASE WHEN revoked_at IS NOT NULL THEN 'Cofnięty' WHEN expires_at <= ? THEN 'Wygasł'
                         ELSE 'Aktywny' END AS state
                FROM tokens t JOIN profiles p ON p.id = t.profile_id ORDER BY t.rowid DESC LIMIT 200
                """).param(now()).query(TokenRow.class).list();
    }

    Optional<Token> authenticate(String authorization) {
        if (authorization == null || !authorization.matches("(?i:Bearer) sag_[A-Za-z0-9_-]{43}")) {
            return Optional.empty();
        }
        return db.sql("""
                SELECT t.id, t.profile_id, t.name, p.name AS profile_name
                FROM tokens t JOIN profiles p ON p.id = t.profile_id
                WHERE t.digest = ? AND t.revoked_at IS NULL AND t.expires_at > ?
                """).param(digest(authorization.substring(7))).param(now()).query(Token.class).optional();
    }

    List<OfferedAction> offeredActions(Token token) {
        return db.sql("""
                SELECT a.id, a.name, a.kind, h.name AS host
                FROM actions a JOIN hosts h ON h.id = a.host_id
                WHERE a.profile_id = ? ORDER BY a.name
                """).param(token.profileId()).query(OfferedAction.class).list();
    }

    Optional<Work> work(Token token, String actionId) {
        return db.sql("""
                SELECT a.id, a.name, a.kind, a.command, a.remote_path, a.file_id, f.payload,
                       h.id AS host_id, h.name AS host_name, h.address, h.port, h.username, h.fingerprint,
                       h.auth_type, h.credential, h.passphrase
                FROM actions a JOIN hosts h ON h.id = a.host_id LEFT JOIN files f ON f.id = a.file_id
                JOIN tokens t ON t.profile_id = a.profile_id
                WHERE a.id = ? AND t.id = ? AND t.revoked_at IS NULL AND t.expires_at > ?
                """).param(actionId).param(token.id()).param(now()).query((row, number) ->
                new Work(row.getString("id"), row.getString("name"), row.getString("kind"), row.getString("command"),
                        row.getString("remote_path"), row.getString("file_id"), row.getBytes("payload"),
                        new Host(row.getString("host_id"), row.getString("host_name"), row.getString("address"),
                                row.getInt("port"), row.getString("username"), row.getString("fingerprint"),
                                row.getString("auth_type")), row.getBytes("credential"), row.getBytes("passphrase")))
                .optional();
    }

    long startAudit(Token token, Work work) {
        byte[] snapshot = work.command() == null ? null
                : vault.seal(work.command().getBytes(StandardCharsets.UTF_8), "audit-command");
        return db.sql("""
                INSERT INTO audit (occurred_at, profile_name, token_id, token_name, action_name, status, command_snapshot)
                VALUES (?, ?, ?, ?, ?, 'Rozpoczęto', ?) RETURNING id
                """).param(now()).param(token.profileName()).param(token.id()).param(token.name()).param(work.name())
                .param(snapshot)
                .query(Long.class).single();
    }

    void finishAudit(long id, String status) {
        db.sql("UPDATE audit SET status = ? WHERE id = ?").param(status).param(id).update();
    }

    List<AuditRow> audit(int page) {
        return db.sql("""
                SELECT datetime(occurred_at, 'unixepoch') AS time, profile_name, token_name, action_name,
                       status, command_snapshot
                FROM audit ORDER BY id DESC LIMIT ? OFFSET ?
                """).param(AUDIT_PAGE_SIZE + 1).param((page - 1) * AUDIT_PAGE_SIZE)
                .query((row, index) -> {
                    byte[] snapshot = row.getBytes("command_snapshot");
                    String command = snapshot == null ? null
                            : new String(vault.open(snapshot, "audit-command"), StandardCharsets.UTF_8);
                    return new AuditRow(row.getString("time"), row.getString("profile_name"),
                            row.getString("token_name"), row.getString("action_name"), row.getString("status"), command);
                }).list();
    }

    void delete(String type, String id) {
        String sql = switch (type) {
            case "host" -> "DELETE FROM hosts WHERE id = ?";
            case "file" -> "DELETE FROM files WHERE id = ?";
            case "profile" -> "DELETE FROM profiles WHERE id = ?";
            case "action" -> "DELETE FROM actions WHERE id = ?";
            default -> throw new ResponseStatusException(NOT_FOUND);
        };
        requireUpdated(db.sql(sql).param(id).update());
    }

    static String newId() {
        return UUID.randomUUID().toString();
    }

    private static void requireUpdated(int count) {
        if (count != 1) {
            throw new ResponseStatusException(NOT_FOUND);
        }
    }

    private byte[] sealText(String secret, String context) {
        byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
        try {
            return vault.seal(bytes, context);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static long now() {
        return Instant.now().getEpochSecond();
    }

    private static String digest(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
