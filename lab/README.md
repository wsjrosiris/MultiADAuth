# Multi-AD Docker Test Lab (EN / DE)

[English](#english) | [Deutsch](#deutsch)

---

<a name="english"></a>
## 🇬🇧 English

This directory provides an isolated Docker test environment with two untrusted Samba Active Directory Domain Controllers and a Windows 10 Enterprise test client:

| Container | Role | IP (`lab_multiad-lab`) | Domain / Realm | Test Account |
|---|---|---|---|---|
| `multiad-dc-primary` | Primary Samba AD DC | `172.28.0.10` | `ad1.lab` / `AD1.LAB` | `alice@ad1.lab` / `AlicePass2026!` |
| `multiad-dc-untrusted` | Untrusted Samba AD DC + SMB & HTTP SPNEGO | `172.28.0.11` | `corp-b.local` / `CORP-B.LOCAL` | `max@corp-b.local` / `MaxPass2026!` |
| `multiad-win-client` | Windows 10 Enterprise Client (`dockurr/windows`) | `172.28.0.20` | Workgroup or `ad1.lab` | `Docker` / `DockerPass2026!` |

### Endpoints on `multiad-dc-untrusted` (`corp-b.local`)
- **HTTP Kerberos/SPNEGO:** `http://app.corp-b.local/`
- **SMB Share:** `\\dc2.corp-b.local\shared\welcome.txt`

### Accessing `multiad-win-client`
- **Web VNC (Desktop & Lockscreen testing):** `http://127.0.0.1:8008`
- **RDP:** `127.0.0.1:13391` (`Docker` / `DockerPass2026!` or `AD1\alice` / `AlicePass2026!`)

### Start / Stop
```powershell
docker compose -f lab/docker-compose.yml up -d
docker compose -f lab/docker-compose.yml down        # Stop containers (keep volumes)
docker compose -f lab/docker-compose.yml down -v     # Remove containers and volumes
```

---

<a name="deutsch"></a>
## 🇩🇪 Deutsch

Dieses Verzeichnis enthält eine isolierte Testumgebung mit zwei nicht vertrauenswürdigen Samba-AD-Domänen und einem Windows-10-Client:

| Container | Rolle | IP (`lab_multiad-lab`) | Domäne / Realm | Test-Konto |
|---|---|---|---|---|
| `multiad-dc-primary` | Primärer Samba AD DC | `172.28.0.10` | `ad1.lab` / `AD1.LAB` | `alice@ad1.lab` / `AlicePass2026!` |
| `multiad-dc-untrusted` | Fremder AD DC (ohne Trust) + SMB & HTTP SPNEGO | `172.28.0.11` | `corp-b.local` / `CORP-B.LOCAL` | `max@corp-b.local` / `MaxPass2026!` |
| `multiad-win-client` | Windows 10 Enterprise Test-Client (`dockurr/windows`) | `172.28.0.20` | Workgroup oder `ad1.lab` | `Docker` / `DockerPass2026!` |

### Endpunkte auf `multiad-dc-untrusted` (`corp-b.local`)
- **HTTP Kerberos/SPNEGO:** `http://app.corp-b.local/`
- **SMB Share:** `\\dc2.corp-b.local\shared\welcome.txt`

### Zugriff auf `multiad-win-client`
- **Web-VNC (Desktop & Lockscreen testen):** `http://127.0.0.1:8008`
- **RDP:** `127.0.0.1:13391` (`Docker` / `DockerPass2026!` oder `AD1\alice` / `AlicePass2026!`)

### Lab starten / stoppen
```powershell
docker compose -f lab/docker-compose.yml up -d
docker compose -f lab/docker-compose.yml down        # Container stoppen (Volumes bleiben)
docker compose -f lab/docker-compose.yml down -v     # Alles inkl. Volumes entfernen
```
