package com.github.wprusik.sshagentgateway;

import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyEncryptionContext;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyPairResourceWriter;
import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.sql.DriverManager;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SshAgentGatewayApplicationTests {
    private static final String MASTER = Base64.getEncoder().encodeToString(new byte[32]);
    private static final String ADMIN_PASSWORD = "test-admin-long-password";
    private static final String SSH_PASSWORD = "ssh-test-only-password";
    private static final String FILE_CONTENT = "test-certificate-content-with-private-bytes";
    private static final Pattern CSRF = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");
    private static final Pattern TOKEN = Pattern.compile("sag_[A-Za-z0-9_-]{43}");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @TempDir
    static Path directory;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("gateway.database", () -> directory.resolve("test.sqlite").toString());
        registry.add("gateway.master-key", () -> MASTER);
        registry.add("gateway.admin-password", () -> ADMIN_PASSWORD);
    }

    @LocalServerPort
    int port;
    @Autowired
    GatewayStore store;
    @Autowired
    Vault vault;

    @Test
    void panelAndAgentBrokerPasswordKeyAndSftp() throws Exception {
        Path serverFiles = Files.createDirectory(directory.resolve("remote"));
        var keys = KeyPairGenerator.getInstance("Ed25519", new BouncyCastleProvider());
        KeyPair hostKey = keys.generateKeyPair();
        KeyPair loginKey = keys.generateKeyPair();
        try (SshServer server = SshServer.setUpDefaultServer();
             HttpClient browser = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
             HttpClient agent = HttpClient.newHttpClient()) {
            server.setHost("127.0.0.1");
            server.setPort(0);
            server.setKeyPairProvider(session -> List.of(hostKey));
            server.setPasswordAuthenticator((name, password, session) -> name.equals("deploy") && password.equals(SSH_PASSWORD));
            server.setPublickeyAuthenticator((name, key, session) -> name.equals("deploy") && KeyUtils.compareKeys(key, loginKey.getPublic()));
            server.setCommandFactory((channel, command) -> new FixedCommand(command));
            server.setFileSystemFactory(new VirtualFileSystemFactory(serverFiles));
            server.setSubsystemFactories(List.of(new SftpSubsystemFactory.Builder().build()));
            server.start();

            var login = get(browser, "/login");
            assertThat(login.body()).contains("Zaloguj");
            assertThat(post(browser, "/login", Map.of("_csrf", csrf(login.body()), "username", "admin",
                    "password", ADMIN_PASSWORD)).statusCode()).isEqualTo(302);
            var profilesPage = get(browser, "/");
            assertThat(profilesPage.statusCode()).isEqualTo(200);
            var blocked = post(browser, "/admin/profiles", Map.of("name", "Bez CSRF"));
            assertThat(blocked.statusCode()).isEqualTo(403);
            assertThat(get(browser, "/api/v1/actions").statusCode()).isEqualTo(401);
            String csrf = csrf(profilesPage.body());

            String fingerprint = KeyUtils.getFingerPrint(hostKey.getPublic());
            assertRedirect(post(browser, "/admin/hosts", hostForm("VPS testowy", server.getPort(), fingerprint,
                    Map.of("authType", "password", "password", SSH_PASSWORD), csrf)));
            assertRedirect(post(browser, "/admin/hosts", hostForm("VPS z kluczem", server.getPort(), fingerprint,
                    Map.of("authType", "key", "privateKey", privateKey(loginKey), "passphrase", "test-passphrase"), csrf)));
            assertRedirect(post(browser, "/admin/hosts", hostForm("Zły odcisk", server.getPort(), "SHA256:" + "A".repeat(43),
                    Map.of("authType", "password", "password", SSH_PASSWORD), csrf)));
            assertThat(get(browser, "/?page=hosts").body()).contains("VPS testowy").doesNotContain(SSH_PASSWORD);
            assertThat(addFile(browser, csrf, "", FILE_CONTENT).statusCode()).isEqualTo(302);
            assertThat(get(browser, "/?page=files").body()).contains("Certyfikat testowy").doesNotContain(FILE_CONTENT);
            assertRedirect(post(browser, "/admin/profiles", Map.of("name", "Test", "_csrf", csrf)));
            String profileId = store.profiles().getFirst().id();
            assertThat(get(browser, "/").body()).contains("Brak akcji w tym profilu");

            String fileId = store.files().getFirst().id();
            action(browser, csrf, profileId, "VPS testowy", "Sprawdź status", Map.of("kind", "command", "command", "test-status"));
            action(browser, csrf, profileId, "VPS z kluczem", "Wgraj certyfikat",
                    Map.of("kind", "upload", "fileId", fileId, "remotePath", "/cert.pem"));
            action(browser, csrf, profileId, "Zły odcisk", "Niepoprawny odcisk", Map.of("kind", "command", "command", "test-status"));
            assertThat(get(browser, "/").body()).contains("Sprawdź status", "Wgraj certyfikat");

            String token = issue(browser, csrf, profileId, "Codex testowy");
            var catalog = api(agent, token, "", false);
            assertThat(catalog.statusCode()).isEqualTo(200);
            assertThat(catalog.body()).doesNotContain(SSH_PASSWORD, FILE_CONTENT, "test-status", "/cert.pem");
            JsonNode actions = JSON.readTree(catalog.body()).path("actions");
            assertThat(actions).hasSize(3);
            String commandId = actionId(actions, "Sprawdź status");
            String uploadId = actionId(actions, "Wgraj certyfikat");
            String wrongHostId = actionId(actions, "Niepoprawny odcisk");
            store.createProfile("Inny profil");
            String otherId = store.profiles().stream().filter(p -> p.name().equals("Inny profil")).findFirst().orElseThrow().id();
            String otherToken = issue(browser, csrf, otherId, "Inny agent");
            assertThat(api(agent, otherToken, "/" + commandId + "/run", true).statusCode()).isEqualTo(404);
            assertThat(api(agent, token, "/" + wrongHostId + "/run", true).statusCode()).isEqualTo(502);

            var run = api(agent, token, "/" + commandId + "/run", true);
            assertThat(run.statusCode()).isEqualTo(200);
            assertThat(JSON.readTree(run.body()).path("stdout").asText()).isEqualTo("test-status");
            var upload = api(agent, token, "/" + uploadId + "/run", true);
            assertThat(upload.statusCode()).withFailMessage(upload.body()).isEqualTo(200);
            assertThat(upload.body()).doesNotContain(FILE_CONTENT);
            assertThat(Files.readString(serverFiles.resolve("cert.pem"))).isEqualTo(FILE_CONTENT);
            assertRedirect(addFile(browser, csrf, fileId, "rotated-certificate-content"));
            assertThat(api(agent, token, "/" + uploadId + "/run", true).statusCode()).isEqualTo(200);
            assertThat(Files.readString(serverFiles.resolve("cert.pem"))).isEqualTo("rotated-certificate-content");
            assertThat(get(browser, "/?page=audit").body())
                    .contains("Wgraj certyfikat", "Wykonano", "Błąd SSH/SFTP", "<pre>test-status</pre>");
            var auditToken = new GatewayStore.Token("test-id", profileId, "Test stronicowania", "Profil testowy");
            var auditWork = new GatewayStore.Work("test-action", "Wpis stronicowania", "command", "test-page",
                    null, null, null, null, null, null);
            for (int entry = 0; entry < GatewayStore.AUDIT_PAGE_SIZE; entry++) {
                store.startAudit(auditToken, auditWork);
            }
            assertThat(get(browser, "/?page=audit").body())
                    .contains("Starsze", "<pre>test-page</pre>").doesNotContain("<pre>test-status</pre>");
            assertThat(get(browser, "/?page=audit&auditPage=2").body())
                    .contains("Nowsze", "<pre>test-status</pre>").doesNotContain("<pre>test-page</pre>");

            String tokenId = store.tokens().stream().filter(t -> t.name().equals("Codex testowy")).findFirst().orElseThrow().id();
            assertRedirect(post(browser, "/admin/tokens/" + tokenId + "/revoke", Map.of("_csrf", csrf)));
            assertThat(api(agent, token, "", false).statusCode()).isEqualTo(401);
            String stored = new String(Files.readAllBytes(directory.resolve("test.sqlite")), UTF_8);
            assertThat(stored).doesNotContain(token, SSH_PASSWORD, FILE_CONTENT, "rotated-certificate-content", "OPENSSH PRIVATE KEY");
        }
    }

    @Test
    void vaultBindsCiphertextToItsContextAndRejectsTampering() {
        byte[] ciphertext = vault.seal("payload".getBytes(UTF_8), "file|a");
        assertThat(vault.open(ciphertext, "file|a")).isEqualTo("payload".getBytes(UTF_8));
        assertThatThrownBy(() -> vault.open(ciphertext, "file|b")).isInstanceOf(IllegalStateException.class);
        ciphertext[ciphertext.length - 1] ^= 1;
        assertThatThrownBy(() -> vault.open(ciphertext, "file|a")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void tenthFailedLoginBlocksOnlyNewLoginsUntilExpiry() throws Exception {
        String database = directory.resolve("test.sqlite").toString();
        try (HttpClient admin = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
             HttpClient browser = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
             var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var expire = connection.prepareStatement("UPDATE login_attempts SET blocked_until = 1 WHERE address = ?")) {
            expire.setString(1, "127.0.0.1");
            try {
                String adminCsrf = csrf(get(admin, "/login").body());
                assertRedirect(post(admin, "/login", Map.of("_csrf", adminCsrf, "username", "admin", "password", "wrong")));
                assertRedirect(post(admin, "/login", Map.of("_csrf", adminCsrf, "username", "admin", "password", ADMIN_PASSWORD)));
                String csrf = csrf(get(browser, "/login").body());
                assertThat(post(admin, "/login", Map.of("username", "admin", "password", "wrong")).statusCode())
                        .isEqualTo(403);

                for (int attempts = 0; attempts < 9; attempts++) {
                    var rejected = post(browser, "/login", Map.of("_csrf", csrf, "username", "unknown", "password", "wrong"));
                    assertThat(rejected.statusCode()).isEqualTo(302);
                    assertThat(rejected.headers().firstValue("location")).hasValueSatisfying(
                            location -> assertThat(location).endsWith("/login?error"));
                }
                var blocked = post(browser, "/login", Map.of("_csrf", csrf, "username", "admin", "password", "wrong"));
                assertThat(blocked.statusCode()).isEqualTo(429);
                assertThat(blocked.headers().firstValue("retry-after")).contains("600");
                assertThat(blocked.body()).contains("Za dużo błędnych prób");

                var spoofed = request("/login").header("X-Forwarded-For", "192.0.2.123")
                        .header("Forwarded", "for=192.0.2.123");
                var legitimate = Map.of("_csrf", csrf, "username", "admin", "password", ADMIN_PASSWORD);
                assertThat(post(browser, spoofed, legitimate).statusCode()).isEqualTo(429);
                assertThat(get(admin, "/").statusCode()).isEqualTo(200);
                assertThat(get(browser, "/api/v1/actions").statusCode()).isEqualTo(401);
                assertThat(new GatewayStore(vault, database).loginBlockUntil("127.0.0.1"))
                        .isGreaterThan(Instant.now().getEpochSecond());
                assertThat(expire.executeUpdate()).isEqualTo(1);
                assertRedirect(post(browser, "/login", legitimate));
                assertThat(get(browser, "/").statusCode()).isEqualTo(200);
                assertThat(store.loginBlockUntil("127.0.0.1")).isZero();
            } finally {
                expire.executeUpdate();
                store.clearLoginFailures("127.0.0.1");
            }
        }
    }

    private void action(HttpClient browser, String csrf, String profileId, String host, String label,
                        Map<String, String> options) throws Exception {
        String hostId = store.hosts().stream().filter(h -> h.name().equals(host)).findFirst().orElseThrow().id();
        var fields = new java.util.HashMap<>(options);
        fields.putAll(Map.of("_csrf", csrf, "profileId", profileId, "hostId", hostId, "name", label));
        assertRedirect(post(browser, "/admin/actions", fields));
    }

    private static Map<String, String> hostForm(String name, int port, String fingerprint, Map<String, String> credential, String csrf) {
        var fields = new java.util.HashMap<>(credential);
        fields.putAll(Map.of("name", name, "address", "127.0.0.1", "port", Integer.toString(port),
                "username", "deploy", "fingerprint", fingerprint, "_csrf", csrf));
        return fields;
    }

    private static String privateKey(KeyPair pair) throws Exception {
        var output = new ByteArrayOutputStream();
        var context = new OpenSSHKeyEncryptionContext();
        context.setCipherType("256");
        context.setPassword("test-passphrase");
        OpenSSHKeyPairResourceWriter.INSTANCE.writePrivateKey(pair, "test", context, output);
        return output.toString(UTF_8);
    }

    private HttpResponse<String> addFile(HttpClient client, String csrf, String id, String content) throws Exception {
        String boundary = UUID.randomUUID().toString();
        var parts = new ArrayList<String>();
        Map.of("_csrf", csrf, "id", id, "name", "Certyfikat testowy").forEach((key, value) ->
                parts.add("--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + key + "\"\r\n\r\n" + value + "\r\n"));
        parts.add("--" + boundary + "\r\nContent-Disposition: form-data; name=\"content\"; filename=\"cert.pem\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n" + content + "\r\n--" + boundary + "--\r\n");
        return client.send(request("/admin/files").header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofString(String.join("", parts))).build(), HttpResponse.BodyHandlers.ofString());
    }

    private String issue(HttpClient client, String csrf, String profileId, String name) throws Exception {
        var response = post(client, "/admin/tokens", Map.of("_csrf", csrf, "profileId", profileId, "name", name, "hours", "1"));
        assertThat(response.statusCode()).isEqualTo(200);
        var token = TOKEN.matcher(response.body());
        assertThat(token.find()).isTrue();
        return token.group();
    }

    private static String csrf(String html) {
        var match = CSRF.matcher(html);
        assertThat(match.find()).as("rendered CSRF field").isTrue();
        return match.group(1);
    }

    private static String actionId(JsonNode actions, String name) {
        for (JsonNode action : actions) {
            if (action.path("name").asText().equals(name)) {
                return action.path("id").asText();
            }
        }
        throw new AssertionError("Action missing: " + name);
    }

    private HttpResponse<String> api(HttpClient client, String token, String suffix, boolean post) throws Exception {
        var request = request("/api/v1/actions" + suffix).header("Authorization", "Bearer " + token);
        if (post) {
            request.POST(HttpRequest.BodyPublishers.noBody());
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(HttpClient client, String path) throws Exception {
        return client.send(request(path).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(HttpClient client, String path, Map<String, String> fields) throws Exception {
        return post(client, request(path), fields);
    }

    private HttpResponse<String> post(HttpClient client, HttpRequest.Builder request, Map<String, String> fields) throws Exception {
        String body = fields.entrySet().stream().map(entry -> URLEncoder.encode(entry.getKey(), UTF_8)
                + "=" + URLEncoder.encode(entry.getValue(), UTF_8)).collect(Collectors.joining("&"));
        return client.send(request.header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(45));
    }

    private static void assertRedirect(HttpResponse<String> response) {
        assertThat(response.statusCode()).withFailMessage(response.body()).isEqualTo(302);
    }

    private static final class FixedCommand implements Command {
        private final String command;
        private OutputStream stdout;
        private ExitCallback exit;

        private FixedCommand(String command) {
            this.command = command;
        }

        @Override public void setInputStream(InputStream stream) {}
        @Override public void setOutputStream(OutputStream stream) { stdout = stream; }
        @Override public void setErrorStream(OutputStream stream) {}
        @Override public void setExitCallback(ExitCallback callback) { exit = callback; }
        @Override public void destroy(ChannelSession channel) {}

        @Override
        public void start(ChannelSession channel, Environment environment) throws IOException {
            stdout.write(command.getBytes(UTF_8));
            stdout.flush();
            exit.onExit(0);
        }
    }
}
