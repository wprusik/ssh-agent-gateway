package com.github.wprusik.sshagentgateway;

import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.io.IOException;
import java.sql.SQLException;
import java.util.stream.Collectors;

import static org.springframework.http.HttpStatus.NOT_FOUND;

@Controller
class AdminController {
    private final GatewayStore store;

    AdminController(GatewayStore store) {
        this.store = store;
    }

    @GetMapping("/login")
    String login() {
        return "login";
    }

    @GetMapping("/")
    String dashboard(Model model, @RequestParam(defaultValue = "profiles") String page,
                     @RequestParam(defaultValue = "1") int auditPage) {
        model.addAttribute("page", page);
        switch (page) {
            case "profiles" -> {
                model.addAttribute("profiles", store.profiles());
                model.addAttribute("actions", store.actions().stream()
                        .collect(Collectors.groupingBy(GatewayStore.Action::profileId)));
                model.addAttribute("hosts", store.hosts());
                model.addAttribute("files", store.files());
                model.addAttribute("tokens", store.tokens());
            }
            case "hosts" -> model.addAttribute("hosts", store.hosts());
            case "files" -> model.addAttribute("files", store.files());
            case "audit" -> {
                int current = Math.clamp(auditPage, 1, GatewayStore.AUDIT_LIMIT / GatewayStore.AUDIT_PAGE_SIZE);
                var entries = store.audit(current);
                int shown = Math.min(entries.size(), GatewayStore.AUDIT_PAGE_SIZE);
                model.addAttribute("audit", entries.subList(0, shown));
                model.addAttribute("auditPage", current);
                model.addAttribute("hasOlderAudit", entries.size() > shown);
            }
            default -> throw new ResponseStatusException(NOT_FOUND);
        }
        return "dashboard";
    }

    @PostMapping("/admin/hosts")
    String host(@RequestParam String name, @RequestParam String address, @RequestParam int port,
                @RequestParam String username, @RequestParam String fingerprint, @RequestParam String authType,
                @RequestParam(defaultValue = "") String password, @RequestParam(defaultValue = "") String privateKey,
                @RequestParam(defaultValue = "") String passphrase,
                RedirectAttributes redirect) {
        address = address.trim();
        username = username.trim();
        fingerprint = fingerprint.trim();
        if (!address.matches("[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}|::[a-fA-F0-9:]*")
                || !username.matches("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}")
                || port < 1 || port > 65535 || !fingerprint.matches("SHA256:[A-Za-z0-9+/]{43}")) {
            throw invalid("Podaj poprawny adres, port, użytkownika i fingerprint SHA256 hosta.");
        }
        String credential = authType.equals("key") ? privateKey : password;
        validateCredential(authType, credential, passphrase);
        String secret = authType.equals("key") ? credential.strip() + "\n" : credential;
        store.createHost(new GatewayStore.Host(GatewayStore.newId(), label(name), address, port, username,
                fingerprint, authType), secret, passphrase);
        return success(redirect, "hosts", "Dodano serwer.");
    }

    @PostMapping("/admin/hosts/{id}/rotate")
    String rotate(@PathVariable String id, @RequestParam String credential,
                  @RequestParam(defaultValue = "") String passphrase, RedirectAttributes redirect) {
        var host = store.host(id).orElseThrow(() -> new ResponseStatusException(NOT_FOUND));
        validateCredential(host.authType(), credential, passphrase);
        String secret = host.authType().equals("key") ? credential.strip() + "\n" : credential;
        store.rotateHost(host, secret, passphrase);
        return success(redirect, "hosts", "Zmieniono dane logowania.");
    }

    @PostMapping("/admin/files")
    String file(@RequestParam(defaultValue = "") String id, @RequestParam(defaultValue = "") String name,
                @RequestParam MultipartFile content, RedirectAttributes redirect) throws IOException {
        if (content.isEmpty() || content.getSize() > 2 * 1024 * 1024) {
            throw invalid("Wybierz niepusty plik o rozmiarze do 2 MiB.");
        }
        store.saveFile(id, id.isEmpty() ? label(name) : "", content.getBytes());
        return success(redirect, "files", id.isEmpty() ? "Zapisano plik w sejfie." : "Podmieniono zawartość pliku.");
    }

    @PostMapping("/admin/profiles")
    String profile(@RequestParam String name, RedirectAttributes redirect) {
        store.createProfile(label(name));
        return success(redirect, "profiles", "Dodano profil.");
    }

    @PostMapping("/admin/profiles/{id}/rename")
    String rename(@PathVariable String id, @RequestParam String name, RedirectAttributes redirect) {
        store.renameProfile(id, label(name));
        return success(redirect, "profiles", "Zmieniono nazwę profilu.");
    }

    @PostMapping("/admin/actions")
    String action(@RequestParam String profileId, @RequestParam String hostId, @RequestParam String name,
                  @RequestParam String kind, @RequestParam(defaultValue = "") String command,
                  @RequestParam(defaultValue = "") String fileId, @RequestParam(defaultValue = "") String remotePath,
                  RedirectAttributes redirect) {
        if (kind.equals("command") && !command.isBlank() && command.length() <= 4096
                && command.chars().noneMatch(Character::isISOControl)) {
            store.createAction(profileId, hostId, label(name), kind, command, null, null);
        } else if (kind.equals("upload") && !fileId.isBlank() && safePath(remotePath)) {
            store.createAction(profileId, hostId, label(name), kind, null, fileId, remotePath);
        } else {
            throw invalid("Podaj jednoliniowe polecenie albo wybierz plik i pełną ścieżkę docelową.");
        }
        return success(redirect, "profiles", "Dodano akcję.");
    }

    @PostMapping("/admin/tokens")
    String token(@RequestParam String profileId, @RequestParam String name, @RequestParam int hours, Model model) {
        if (hours < 1 || hours > 720) {
            throw invalid("Token może być ważny od 1 do 720 godzin.");
        }
        model.addAttribute("token", store.issueToken(profileId, label(name), hours));
        return "token";
    }

    @PostMapping("/admin/tokens/{id}/revoke")
    String revoke(@PathVariable String id, RedirectAttributes redirect) {
        store.revokeToken(id);
        return success(redirect, "profiles", "Cofnięto token. Rozpoczęte akcje mogą się zakończyć.");
    }

    @PostMapping("/admin/delete/{type}/{id}")
    String delete(@PathVariable String type, @PathVariable String id, RedirectAttributes redirect) {
        store.delete(type, id);
        String page = switch (type) {
            case "host" -> "hosts";
            case "file" -> "files";
            default -> "profiles";
        };
        return success(redirect, page, "Usunięto wpis.");
    }

    @ExceptionHandler(InvalidForm.class)
    String invalidForm(InvalidForm error, Model model) {
        model.addAttribute("message", error.getMessage());
        return "form-error";
    }

    @ExceptionHandler(DataAccessException.class)
    String constraint(DataAccessException error, Model model) {
        if (error.getMostSpecificCause() instanceof SQLException cause && (cause.getErrorCode() & 255) == 19) {
            model.addAttribute("message", "Ta nazwa jest już używana lub wpis jest powiązany z inną akcją.");
            return "form-error";
        }
        throw error;
    }

    private static boolean safePath(String path) {
        if (!path.startsWith("/") || path.length() > 1024 || path.chars().anyMatch(Character::isISOControl)) {
            return false;
        }
        for (String segment : path.substring(1).split("/", -1)) {
            if (segment.isBlank() || segment.equals(".") || segment.equals("..") || segment.contains("\\")) {
                return false;
            }
        }
        return true;
    }

    private static String label(String value) {
        String clean = value.strip();
        if (clean.isBlank() || clean.length() > 80 || clean.chars().anyMatch(Character::isISOControl)) {
            throw invalid("Nazwa musi mieć od 1 do 80 znaków i mieścić się w jednej linii.");
        }
        return clean;
    }

    private static void validateCredential(String authType, String secret, String passphrase) {
        if (authType.equals("password") && !secret.isEmpty() && secret.length() <= 1024 && passphrase.isEmpty()) {
            return;
        }
        if (authType.equals("key") && secret.length() <= 64 * 1024 && passphrase.length() <= 1024
                && secret.stripLeading().startsWith("-----BEGIN ") && secret.contains("PRIVATE KEY-----")) {
            return;
        }
        throw invalid("Podaj hasło SSH albo klucz prywatny OpenSSH/PEM. Fraza jest opcjonalna dla klucza.");
    }

    private static String success(RedirectAttributes redirect, String page, String message) {
        redirect.addFlashAttribute("notice", message);
        return "redirect:/?page=" + page;
    }

    private static InvalidForm invalid(String message) {
        return new InvalidForm(message);
    }

    private static final class InvalidForm extends RuntimeException {
        InvalidForm(String message) {
            super(message);
        }
    }
}
