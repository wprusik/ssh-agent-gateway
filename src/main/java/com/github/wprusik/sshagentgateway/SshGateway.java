package com.github.wprusik.sshagentgateway;

import jakarta.annotation.PreDestroy;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.auth.password.UserAuthPasswordFactory;
import org.apache.sshd.client.auth.pubkey.UserAuthPublicKeyFactory;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.config.hosts.HostConfigEntryResolver;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.AttributeRepository;
import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.config.keys.FilePasswordProvider;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.digest.BuiltinDigests;
import org.apache.sshd.common.keyprovider.KeyIdentityProvider;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.server.forward.RejectAllForwardingFilter;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import org.apache.sshd.sftp.client.extensions.openssh.OpenSSHPosixRenameExtension;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

@Service
final class SshGateway {
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(8);
    private static final Duration COMMAND_TIMEOUT = Duration.ofSeconds(20);
    private static final AttributeRepository.AttributeKey<String> FINGERPRINT = new AttributeRepository.AttributeKey<>();
    private final ScheduledThreadPoolExecutor deadlines = new ScheduledThreadPoolExecutor(
            1, Thread.ofPlatform().daemon().name("gateway-ssh-deadline").factory());
    private final SshClient client = SshClient.setUpDefaultClient();
    private final Vault vault;

    SshGateway(Vault vault) {
        this.vault = vault;
        deadlines.setRemoveOnCancelPolicy(true);
        client.setHostConfigEntryResolver(HostConfigEntryResolver.EMPTY);
        client.setKeyIdentityProvider(KeyIdentityProvider.EMPTY_KEYS_PROVIDER);
        client.setForwardingFilter(RejectAllForwardingFilter.INSTANCE);
        client.setServerKeyVerifier((session, address, key) -> {
            var context = session.getConnectionContext();
            return context != null
                    && KeyUtils.getFingerPrint(BuiltinDigests.sha256, key).equals(context.getAttribute(FINGERPRINT));
        });
        CoreModuleProperties.IO_CONNECT_TIMEOUT.set(client, CONNECT_TIMEOUT);
        CoreModuleProperties.CHANNEL_OPEN_TIMEOUT.set(client, CONNECT_TIMEOUT);
        client.start();
    }

    @PreDestroy
    void stop() {
        deadlines.shutdownNow();
        client.stop();
    }

    record Result(String status, Integer exitCode, String stdout, String stderr, boolean truncated) {}

    Result execute(GatewayStore.Work work) throws IOException, GeneralSecurityException {
        var host = work.host();
        var context = AttributeRepository.ofKeyValuePair(FINGERPRINT, host.fingerprint());
        var connection = client.connect(host.username(), host.address(), host.port(), context, null);
        try (ClientSession session = connection.verify(CONNECT_TIMEOUT).getSession()) {
            var deadline = deadlines.schedule(() -> session.close(true), 32, TimeUnit.SECONDS);
            try {
                session.setUserAuthFactories(host.authType().equals("password")
                        ? List.of(UserAuthPasswordFactory.INSTANCE) : List.of(UserAuthPublicKeyFactory.INSTANCE));
                useCredential(session, work);
                session.auth().verify(CONNECT_TIMEOUT);
                return work.kind().equals("command") ? command(session, work.command()) : upload(session, work);
            } finally {
                deadline.cancel(false);
            }
        } finally {
            if (!connection.isConnected()) {
                connection.cancel();
            }
        }
    }

    private void useCredential(ClientSession session, GatewayStore.Work work)
            throws IOException, GeneralSecurityException {
        String context = work.host().context();
        byte[] secret = vault.open(work.credential(), context + "|credential");
        byte[] passphrase = null;
        try {
            if (work.host().authType().equals("password")) {
                session.addPasswordIdentity(new String(secret, StandardCharsets.UTF_8));
                return;
            }
            passphrase = work.passphrase() == null ? null : vault.open(work.passphrase(), context + "|passphrase");
            FilePasswordProvider provider = passphrase == null ? FilePasswordProvider.EMPTY
                    : FilePasswordProvider.of(new String(passphrase, StandardCharsets.UTF_8));
            var keys = SecurityUtils.loadKeyPairIdentities(session, NamedResource.ofName("vault-key"),
                    new ByteArrayInputStream(secret), provider);
            if (keys == null || !keys.iterator().hasNext()) {
                throw new GeneralSecurityException("Nie znaleziono klucza prywatnego");
            }
            for (var key : keys) {
                session.addPublicKeyIdentity(key);
            }
        } finally {
            Arrays.fill(secret, (byte) 0);
            if (passphrase != null) {
                Arrays.fill(passphrase, (byte) 0);
            }
        }
    }

    private Result command(ClientSession session, String command) throws IOException {
        var stdout = new LimitedOutput();
        var stderr = new LimitedOutput();
        try (var channel = session.createExecChannel(command)) {
            channel.setOut(stdout);
            channel.setErr(stderr);
            channel.open().verify(CONNECT_TIMEOUT);
            if (!channel.waitFor(Set.of(ClientChannelEvent.CLOSED), COMMAND_TIMEOUT)
                    .contains(ClientChannelEvent.CLOSED)) {
                channel.close(true);
                throw new IOException("Przekroczono czas komendy");
            }
            Integer exitCode = channel.getExitStatus();
            if (exitCode == null) {
                throw new IOException("Brak kodu zakończenia komendy");
            }
            return new Result(exitCode == 0 ? "ok" : "command_failed", exitCode,
                    stdout.text(), stderr.text(), stdout.truncated() || stderr.truncated());
        }
    }

    private Result upload(ClientSession session, GatewayStore.Work work) throws IOException {
        String path = work.remotePath();
        String temporary = path.substring(0, path.lastIndexOf('/') + 1) + ".sag-" + GatewayStore.newId();
        byte[] payload = vault.open(work.file(), "file|" + work.fileId());
        try (SftpClient sftp = SftpClientFactory.instance().createSftpClient(session)) {
            boolean created = false;
            try {
                try (var handle = sftp.open(temporary, SftpClient.OpenMode.Write, SftpClient.OpenMode.Create,
                        SftpClient.OpenMode.Exclusive)) {
                    created = true;
                    sftp.setStat(handle, new SftpClient.Attributes().perms(0600));
                    for (int offset = 0; offset < payload.length; offset += 32768) {
                        sftp.write(handle, offset, payload, offset, Math.min(32768, payload.length - offset));
                    }
                }
                var posix = sftp.getExtension(OpenSSHPosixRenameExtension.class);
                if (posix != null && posix.isSupported()) {
                    posix.posixRename(temporary, path);
                } else if (sftp.getVersion() >= 5) {
                    sftp.rename(temporary, path, SftpClient.CopyMode.Atomic, SftpClient.CopyMode.Overwrite);
                } else {
                    throw new IOException("Serwer SFTP nie obsługuje podmiany atomowej");
                }
                created = false;
            } finally {
                if (created) {
                    try {
                        sftp.remove(temporary);
                    } catch (IOException ignored) {
                        // Po utracie sesji sprzątanie należy do administratora serwera.
                    }
                }
            }
            return new Result("ok", null, "", "", false);
        } finally {
            Arrays.fill(payload, (byte) 0);
        }
    }

    private static final class LimitedOutput extends OutputStream {
        private static final int LIMIT = 32 * 1024;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private boolean truncated;

        @Override
        public synchronized void write(int value) {
            if (buffer.size() < LIMIT) {
                buffer.write(value);
            } else {
                truncated = true;
            }
        }

        @Override
        public synchronized void write(byte[] bytes, int offset, int length) {
            int count = Math.min(length, LIMIT - buffer.size());
            buffer.write(bytes, offset, count);
            truncated |= count < length;
        }

        synchronized String text() {
            return buffer.toString(StandardCharsets.UTF_8);
        }

        synchronized boolean truncated() {
            return truncated;
        }
    }
}
