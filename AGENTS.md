# Mapa projektu

- `pom.xml` — Java 25, Spring Boot, SQLite i Apache MINA SSHD.
- `docker/` — Dockerfile i Compose z montowaniem lokalnego katalogu `data/`.
- `src/main/java/com/github/wprusik/sshagentgateway/` — `AdminController` obsługuje panel, `AgentController` obsługuje API, `GatewayStore` zapisuje dane, `Vault` szyfruje sekrety, `SshGateway` wykonuje operacje SSH/SFTP, `WebSecurity` konfiguruje uwierzytelnianie.
- `src/main/resources/` — konfiguracja, schemat SQLite, szablony Thymeleaf i CSS.
- `src/test/` — testy aplikacji i lokalnego przepływu SSH/SFTP.
- `.agents/skills/ssh-agent-gateway/` — skill Codexa do bezpośredniego wywołania API. `ssh-agent-gateway-skill.zip` zawiera jego wersję do importu.

## Praca w repozytorium

- Zacznij od pliku odpowiadającego za zmieniany przepływ. Uruchom `mvn test`, gdy zmieniasz kod Java.
- Agent uruchamia akcję według ID. Profil wiąże ją z serwerem i ustaloną operacją. Zachowaj filtrowanie akcji po ważnym tokenie, weryfikację klucza hosta i ochronę CSRF panelu.
- Sekrety i tokeny trzymaj poza repozytorium, logami i odpowiedziami API. Przykłady i testy mają używać danych testowych.
