package com.github.wprusik.sshagentgateway;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Semaphore;

@RestController
@RequestMapping("/api/v1/actions")
class AgentController {
    private final GatewayStore store;
    private final SshGateway ssh;
    private final Semaphore slots = new Semaphore(4);

    AgentController(GatewayStore store, SshGateway ssh) {
        this.store = store;
        this.ssh = ssh;
    }

    record Catalog(String profile, List<GatewayStore.OfferedAction> actions) {}

    @GetMapping
    Catalog list(@AuthenticationPrincipal GatewayStore.Token token) {
        return new Catalog(token.profileName(), store.offeredActions(token));
    }

    @PostMapping("/{id}/run")
    ResponseEntity<?> run(@AuthenticationPrincipal GatewayStore.Token token, @PathVariable String id) {
        if (!slots.tryAcquire()) {
            return ResponseEntity.status(429).body(Map.of("status", "busy"));
        }
        try {
            var work = store.work(token, id);
            if (work.isEmpty()) {
                return ResponseEntity.status(404).body(Map.of("status", "action_not_found"));
            }
            long audit = store.startAudit(token, work.get());
            SshGateway.Result result;
            try {
                result = ssh.execute(work.get());
            } catch (IOException | GeneralSecurityException | IllegalStateException ex) {
                store.finishAudit(audit, "Błąd SSH/SFTP");
                return ResponseEntity.status(502).body(Map.of("status", "ssh_failed"));
            }
            store.finishAudit(audit, result.status().equals("ok") ? "Wykonano" : "Błąd polecenia");
            return ResponseEntity.ok(result);
        } finally {
            slots.release();
        }
    }
}
