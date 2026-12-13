# SSH Agent Gateway

## Start z Dockerem

Uruchom w PowerShell 7 z katalogu `docker/`.

```powershell
New-Item -ItemType Directory -Force ../data | Out-Null
$env:GATEWAY_MASTER_KEY = Read-Host 'Klucz sejfu' -MaskInput
$env:GATEWAY_ADMIN_PASSWORD = Read-Host 'Hasło admina (min. 16 znaków)' -MaskInput
docker compose up --build -d
```

Otwórz [panel](http://127.0.0.1:8080/) i zaloguj się jako `admin`. SQLite zapisuje się w `../data/gateway.sqlite` na hoście.

Po 10 kolejnych błędnych logowaniach panel nakłada 10 minut blokady na adres IP połączenia. Za reverse proxy klienci mogą współdzielić adres proxy.

Dla nowej bazy wygeneruj klucz poleceniem `[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))`. Zachowaj go w menedżerze sekretów i używaj tego samego klucza przy każdym starcie.

Jeśli używasz `docker/.env`, ujmij wartości zawierające `$` w pojedyncze cudzysłowy.

- Na Linuksie utwórz `../data/` i ustaw `export GATEWAY_UID="$(id -u)" GATEWAY_GID="$(id -g)"` przed startem.
- Zatrzymaj gateway przez `docker compose stop`.
- Bez Dockera ustaw te same sekrety i uruchom `mvn spring-boot:run` z katalogu projektu z JDK 25.

## VPS i Codex

1. W **Serwerach SSH** dodaj adres, konto, hasło lub klucz oraz odcisk SHA256 hosta z zaufanego źródła.
2. W **Profilach agentów** dodaj polecenie SSH lub wysyłkę SFTP z **Sejfu plików**. Katalog docelowy musi istnieć, a serwer musi obsługiwać atomową podmianę SFTP.
3. Wydaj token, ustaw `SSH_GATEWAY_TOKEN` w środowisku Codexa i wywołaj `$ssh-agent-gateway`. Skill łączy się z API uruchomionego przez Ciebie kontenera pod `http://127.0.0.1:8080`. Przy innym porcie ustaw `SSH_GATEWAY_URL`.

Skill jest gotowy w [ZIP-ie](ssh-agent-gateway-skill.zip). Po rozpakowaniu umieść folder `ssh-agent-gateway` w `.agents/skills/` projektu lub w `~/.agents/skills/`. Codex woła API bezpośrednio przez PowerShell.

Poufne pliki wdrażaj kontem SFTP odseparowanym od konta wykonującego polecenia. Przy dostępie zdalnym użyj HTTPS i ustaw agentowi `SSH_GATEWAY_URL`.

API przyjmuje `Authorization: Bearer <token>`. `GET /api/v1/actions` listuje akcje, a `POST /api/v1/actions/{id}/run` uruchamia akcję. Testy uruchomisz przez `mvn test`.
