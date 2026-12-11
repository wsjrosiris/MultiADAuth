<p align="center">
  <img src="assets/multiad.png" width="120" alt="MultiADAuth Logo" />
</p>

# MultiADAuth

**Bilingual:** [English](#english) | [Deutsch](#deutsch) | 📖 **[Step-by-Step Guide & Screenshots](docs/GUIDE.md)**

---

<a name="english"></a>
## 🇬🇧 English

**MultiADAuth** is a lightweight Windows Agent + privileged Windows Service + native Windows Credential Provider built on **.NET 10** and **C++17**, enabling both **domain-joined** and **non-domain-joined (Workgroup / Standalone)** Windows clients and servers to authenticate seamlessly via SSO (Kerberos, NTLM/Credential Manager, HTTP Negotiate, SMB, WinRM, and RDP) against multiple **untrusted Active Directory forests/domains** — without AD trusts and without injecting custom DLLs into `lsass.exe` (fully compatible with **Credential Guard** and **LSA Protection / `RunAsPPL`**).

### Screenshots

| Windows Lockscreen (`Multi-AD Sign-in`) | Agent Status & Profile Manager |
|---|---|
| ![Windows Lockscreen](docs/images/lockscreen-en.png) | ![Agent Status EN](docs/images/agent-status-en.png) |

### How It Works

```mermaid
flowchart LR
    App["App / Browser / SMB / RDP / WinRM"] -->|"1. SSPI Negotiate / Kerberos"| WinLsa["Windows LSA (kerberos.dll & CredMan)"]
    WinLsa -->|"2. HostToRealm + KdcNames"| Reg["HKLM Kerberos & Browser Policies"]
    WinLsa -->|"3. TGT / TGS Request"| KDC["Untrusted AD KDC (Port 88 / KDC Proxy)"]
    Agent["MultiAdAuth.Agent (User Session)"] -->|"4. KerbAddExtraCredentials & CredWriteW"| WinLsa
    Agent -->|"5. Named Pipe IPC"| Svc["MultiAdAuth.Service (LocalSystem)"]
    Svc --> Reg
    Lock["MultiAdAuth.CredentialProvider.dll (LogonUI)"] -->|"6. LDAPS Verify + Shadow Mapping"| Svc
```

### Use Cases
- **M&A, Multi-Forest & Partner Access Without AD Trusts (Domain-Joined):** A workstation joined to `corp-a.local` (`alice@corp-a.local`) needs seamless Kerberos/Negotiate/SMB/SQL SSO to resources in `corp-b.local` (`https://app.corp-b.local`, `\\files.corp-b.local\share`) without establishing cross-forest trusts.
- **Consultants, MSPs & Contractors on Workgroup Laptops:** A standalone/workgroup Windows client connects over VPN to multiple customer ADs using Split-DNS (NRPT), Kerberos, Edge/Chrome SSO, WinRM, and SMB — without joining any customer domain.
- **Admin Jump Hosts & Bastion Servers:** Administrators manage multiple isolated customer or Tier-0 AD environments from one Windows Server via WinRM (`trusted_hosts`), RDP (`TERMSRV`), SMB, and internal web portals.
- **Direct Windows Lockscreen Sign-in Across Untrusted ADs:** Users pick their target AD domain directly on the Windows logon screen (**Multi-AD Sign-in**), authenticate live against that AD, get logged into a mapped local shadow desktop account, and immediately have desktop SSO active.
- **Dev / Test / Staging AD Isolation:** Developers and QA engineers test SPNEGO/Kerberos/Windows-Auth applications across isolated `dev`, `staging`, and `lab` AD forests from one machine.

### Key Features
- **Automatic Resource & UPN Routing:** Extracts hostnames from URLs, UNC paths (`\\server\share`), SPNs (`HTTP/...`, `cifs/...`, `MSSQLSvc/...`), UPNs, and FQDNs and routes them to the matching AD profile.
- **No-Trust Kerberos & CredMan SSO:**
  - Configures `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm` and `Domains\<REALM>` (`KdcNames` / `KdcProxyServer`).
  - Injects AD credentials directly into the active Windows LSA logon session via `LsaCallAuthenticationPackage` (`KerbAddExtraCredentialsMessage`).
  - Syncs session-scoped fallback targets (`*.domain`, `domain`, `TERMSRV/<host>`) into Windows Credential Manager (`CredWriteW`).
- **Workgroup & Standalone Support:** Automatically detects Workgroup vs. Domain join status (`NetGetJoinInformation`) and configures NRPT Split-DNS rules (`DnsPolicyConfig`), Internet Intranet `ZoneMap\Domains`, WinRM `trusted_hosts`, and optional RDP CredSSP delegation (`TERMSRV/*`).
- **Browser SSO:** Updates `AuthServerAllowlist` and `AuthNegotiateDelegateAllowlist` for Microsoft Edge and Google Chrome while preserving pre-existing corporate policies.
- **Windows Lockscreen Domain Picker (`MultiAdAuth.CredentialProvider.dll`):** Native C++ x64 COM Credential Provider displaying a **Multi-AD Sign-in** tile on the Windows logon/unlock screen (`LogonUI.exe`). Verifies credentials live (LDAPS preferred, Negotiate Signing/Sealing fallback) against allowlisted untrusted ADs, maps or provisions a non-admin local shadow account (`ma_<user>_<hash>`) with ACL/DPAPI-protected secrets, and hands off AD credentials via a SID-scoped single-claim IPC flow to `MultiAdAuth.Agent`.
- **Bilingual UI & CLI (English / German):** Automatically detects the Windows UI language and supports live language switching in the Tray Agent (`Language / Sprache`), `--lang en|de` in the CLI, and `HKLM\SOFTWARE\MultiAdAuth\Lockscreen\Language` (`en` / `de`) for the Lockscreen Credential Provider.

### Repository Structure
| Component | Description |
|---|---|
| `src/MultiAdAuth.Core` | DPAPI user vault, DNS SRV discovery, routing matcher, LSA Kerberos & CredMan P/Invoke, bilingual localization |
| `src/MultiAdAuth.Service` | `LocalSystem` Windows Service managing HKLM Kerberos, NRPT, Browser/Workgroup policies, LDAPS-first AD verification, ACL-protected shadow provisioning, and SID-scoped SSO handoff |
| `src/MultiAdAuth.Agent` | Modern WPF Fluent UI & system tray app with Light/Dark theme, live DE/EN switcher, profile edit/pause/routing tester, ticket viewer, and diagnostics |
| `src/MultiAdAuth.Cli` | `multiad.exe` CLI for discovery, enrollment, routing checks, ticket inspection (`klist`), diagnostics, and lockscreen management |
| `src/MultiAdAuth.CredentialProvider` | Native x64 C++ COM Credential Provider DLL for Windows Logon & Unlock |
| `tests/MultiAdAuth.Tests` | xUnit test suite |
| `lab/` | Isolated Docker test lab (2 untrusted Samba AD DCs + Windows 10 Enterprise VM) |

### Quick Start (Build & Install)
```powershell
# 1. Build & test .NET 10 solution
dotnet build MultiAdAuth.slnx
dotnet test MultiAdAuth.slnx

# 2. Build native x64 Credential Provider DLL (Visual Studio Build Tools / MSVC + Windows SDK)
.\src\MultiAdAuth.CredentialProvider\build.bat

# 3. Install & start privileged service (as Administrator)
.\src\MultiAdAuth.Service\bin\Debug\net10.0-windows\MultiAdAuth.Service.exe --install

# 4. Link an untrusted AD profile (in user session)
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe add --upn max@corp-b.local --dns 10.20.0.10 --kdc dc01.corp-b.local
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe test-sso https://app.corp-b.local

# 5. Optional: Register Windows Lockscreen Credential Provider (as Administrator)
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen domains corp-b.local,ad1.lab
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen install
```
👉 Full step-by-step instructions, screenshots, and troubleshooting: **[docs/GUIDE.md](docs/GUIDE.md#english)**

---

<a name="deutsch"></a>
## 🇩🇪 Deutsch

**MultiADAuth** ist ein leichtgewichtiger Windows-Agent + privilegierter Windows-Dienst + nativer Windows Credential Provider auf Basis von **.NET 10** und **C++17**. Damit können sich sowohl **domain-gejointe** als auch **nicht-domain-gejointe (Workgroup-/Standalone-)** Windows-Clients und -Server **automatisch und ohne AD-Trust** per SSO (Kerberos, NTLM/Credential Manager, HTTP Negotiate, SMB, WinRM und RDP) gegen beliebige Active-Directory-Domänen authentifizieren – vollständig kompatibel mit **Credential Guard** und **LSA Protection (`RunAsPPL`)**, da keine eigene DLL in `lsass.exe` geladen wird.

### Screenshots

| Agent-Status & Profilverwaltung (DE) | Fremdes AD hinzufügen (Auto-Discovery) |
|---|---|
| ![Agent Status DE](docs/images/agent-status-de.png) | ![AD hinzufügen DE](docs/images/agent-add-de.png) |

### Anwendungsfälle (Use Cases)
- **M&A, Multi-Forest & Partner-Zugriff ohne AD-Trust (Domain-Joined):** Ein Client in `corp-a.local` (`alice@corp-a.local`) greift nahtlos per Kerberos/Negotiate/SMB/SQL-SSO auf Ressourcen in `corp-b.local` (`https://app.corp-b.local`, `\\files.corp-b.local\share`) zu – ganz ohne Cross-Forest-Trust.
- **Externe Berater, MSPs & Dienstleister mit Workgroup-Notebooks:** Ein nicht-domain-gejointes Windows-Gerät (`WORKGROUP`) greift per VPN über Split-DNS (NRPT), Kerberos, Edge/Chrome-SSO, WinRM und SMB auf verschiedene Kunden-ADs zu, ohne einer Kunden-Domäne beizutreten.
- **Admin-Jump-Hosts & Bastion-Server:** Administratoren verwalten von einem zentralen Windows-Server aus getrennte Kunden- oder Tier-0-AD-Umgebungen per WinRM (`trusted_hosts`), RDP (`TERMSRV`), SMB und Web-Konsolen.
- **Direkte Anmeldung am Windows-Lockscreen über fremde ADs:** Benutzer wählen am Windows-Anmeldebildschirm direkt ihre Ziel-Domäne (**Multi-AD Anmeldung**), werden live gegen dieses AD authentifiziert, über ein lokales Shadow-Konto angemeldet und erhalten sofort aktives Desktop-SSO.
- **Entwicklung, Test & Staging in isolierten AD-Forests:** Entwickler und QA-Teams testen SPNEGO/Kerberos/Windows-Auth-Anwendungen parallel gegen getrennte `dev`-, `staging`- und `lab`-ADs von einem Arbeitsplatz aus.

### Funktionsumfang
- **Automatische Ressourcen- & UPN-Erkennung:** Extrahiert Zielhosts aus URLs, UNC-Pfaden (`\\server\share`), SPNs (`HTTP/...`, `cifs/...`, `MSSQLSvc/...`), UPNs sowie FQDNs und ordnet sie dem passenden AD-Profil zu.
- **Kerberos- & CredMan-SSO ohne Trust:**
  - Pflegt `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm` und `Domains\<REALM>` (`KdcNames` / `KdcProxyServer`).
  - Injiziert AD-Credentials über `LsaCallAuthenticationPackage` (`KerbAddExtraCredentialsMessage`) direkt in die aktive Windows-LSA-Logon-Session.
  - Synchronisiert session-gebundene Fallback-Ziele (`*.domain`, `domain`, `TERMSRV/<host>`) in den Windows Credential Manager (`CredWriteW`).
- **Workgroup- & Standalone-Unterstützung:** Erkennt automatisch Workgroup vs. Domain-Join (`NetGetJoinInformation`) und konfiguriert bei Bedarf NRPT Split-DNS (`DnsPolicyConfig`), Intranet-`ZoneMap\Domains`, WinRM `trusted_hosts` sowie optionale RDP-CredSSP-Delegierung (`TERMSRV/*`).
- **Browser-SSO:** Pflegt `AuthServerAllowlist` & `AuthNegotiateDelegateAllowlist` für Microsoft Edge und Google Chrome unter Beibehaltung bestehender Firmen-GPOs.
- **Windows-Lockscreen-Anmeldung (`MultiAdAuth.CredentialProvider.dll`):** Natives C++ x64 COM-Modul für den Windows-Anmelde-/Sperrbildschirm (`LogonUI.exe`) mit Domänen-Auswahl und freier Domänen-Eingabe. Prüft Zugangsdaten live (LDAPS bevorzugt, Negotiate Signing/Sealing als Fallback) gegen freigegebene ADs, mappt oder erstellt ein nicht-administratives lokales Shadow-Konto (`ma_<user>_<hash>`) mit ACL-/DPAPI-geschütztem Secret und übergibt die AD-Credentials SID-gebunden per One-Time-Handoff an `MultiAdAuth.Agent`.
- **Zweisprachig (Deutsch / Englisch):** Automatische Erkennung der Windows-UI-Sprache sowie Live-Umschaltung im Tray-Agent (`Sprache / Language`), `--lang de|en` in der CLI und optional `HKLM\SOFTWARE\MultiAdAuth\Lockscreen\Language` (`de` / `en`) für den Lockscreen.

### Schnellstart (Build & Einrichtung)
```powershell
# 1. .NET-10-Solution bauen & testen
dotnet build MultiAdAuth.slnx
dotnet test MultiAdAuth.slnx

# 2. Native x64 Credential-Provider-DLL kompilieren (Visual Studio Build Tools / MSVC + Windows SDK)
.\src\MultiAdAuth.CredentialProvider\build.bat

# 3. Privilegierten Windows-Dienst installieren & starten (als Administrator)
.\src\MultiAdAuth.Service\bin\Debug\net10.0-windows\MultiAdAuth.Service.exe --install

# 4. Fremdes AD verknüpfen (im Benutzerkontext)
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe add --upn max@corp-b.local --dns 10.20.0.10 --kdc dc01.corp-b.local
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe test-sso https://app.corp-b.local

# 5. Optional: Windows Lockscreen Credential Provider registrieren (als Administrator)
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen domains corp-b.local,ad1.lab
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen install
```
👉 Ausführliche Schritt-für-Schritt-Anleitung, Screenshots und Fehlerdiagnose: **[docs/GUIDE.md](docs/GUIDE.md#deutsch)**
