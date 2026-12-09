# MultiADAuth

**Bilingual:** [English](#english) | [Deutsch](#deutsch)

---

<a name="english"></a>
## 🇬🇧 English

**MultiADAuth** is a lightweight Windows Agent + privileged Windows Service + native Windows Credential Provider built on **.NET 10** and **C++17**, enabling both **domain-joined** and **non-domain-joined (Workgroup / Standalone)** Windows clients and servers to authenticate seamlessly via SSO (Kerberos, NTLM/Credential Manager, HTTP Negotiate, SMB, WinRM, and RDP) against multiple **untrusted Active Directory forests/domains** — without AD trusts and without injecting custom DLLs into `lsass.exe` (fully compatible with **Credential Guard** and **LSA Protection / `RunAsPPL`**).

### Key Features
- **Automatic Resource & UPN Routing:** Extracts hostnames from URLs, UNC paths (`\\server\share`), SPNs (`HTTP/...`, `cifs/...`, `MSSQLSvc/...`), UPNs, and FQDNs and routes them to the matching AD profile.
- **No-Trust Kerberos & CredMan SSO:**
  - Configures `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm` and `Domains\<REALM>` (`KdcNames` / `KdcProxyServer`).
  - Injects AD credentials directly into the active Windows LSA logon session via `LsaCallAuthenticationPackage` (`KerbAddExtraCredentialsMessage`).
  - Syncs session-scoped fallback targets (`*.domain`, `domain`, `TERMSRV/<host>`) into Windows Credential Manager (`CredWriteW`).
- **Workgroup & Standalone Support:** Automatically detects Workgroup vs. Domain join status (`NetGetJoinInformation`) and configures NRPT Split-DNS rules (`DnsPolicyConfig`), Internet Intranet `ZoneMap\Domains`, WinRM `trusted_hosts`, and optional RDP CredSSP delegation (`TERMSRV/*`).
- **Browser SSO:** Updates `AuthServerAllowlist` and `AuthNegotiateDelegateAllowlist` for Microsoft Edge and Google Chrome while preserving pre-existing corporate policies.
- **Windows Lockscreen Domain Picker (`MultiAdAuth.CredentialProvider.dll`):** Native C++ x64 COM Credential Provider displaying a **Multi-AD Sign-in** tile on the Windows logon/unlock screen (`LogonUI.exe`). Verifies credentials live via LDAP(S) against the chosen untrusted AD, maps or provisions a deterministic local shadow account (`ma_<user>_<hash>`), and securely hands off the verified AD credentials to `MultiAdAuth.Agent` for immediate desktop SSO.
- **Bilingual UI & CLI (English / German):** Automatically detects the Windows UI language and supports live language switching in the Tray Agent (`Language / Sprache`), `--lang en|de` in the CLI, and `HKLM\SOFTWARE\MultiAdAuth\Lockscreen\Language` (`en` / `de`) for the Lockscreen Credential Provider.

### Repository Structure
| Component | Description |
|---|---|
| `src/MultiAdAuth.Core` | DPAPI user vault, DNS SRV discovery, routing matcher, LSA Kerberos & CredMan P/Invoke, bilingual localization |
| `src/MultiAdAuth.Service` | `LocalSystem` Windows Service managing HKLM Kerberos, NRPT, Browser/Workgroup policies, LDAP AD logon verification, local shadow provisioning, and single-claim SSO handoff |
| `src/MultiAdAuth.Agent` | User-session system tray app with live DE/EN switcher, profile manager, ticket viewer, and unlock/VPN auto-refresh |
| `src/MultiAdAuth.Cli` | `multiad.exe` CLI for discovery, enrollment, routing checks, ticket inspection (`klist`), diagnostics, and lockscreen management |
| `src/MultiAdAuth.CredentialProvider` | Native x64 C++ COM Credential Provider DLL for Windows Logon & Unlock |
| `tests/MultiAdAuth.Tests` | xUnit test suite |
| `lab/` | Isolated Docker test lab (2 untrusted Samba AD DCs + Windows 10 Enterprise VM) |

### Build & Test
```powershell
# 1. Build & test .NET 10 solution
dotnet build MultiAdAuth.slnx
dotnet test MultiAdAuth.slnx

# 2. Build native x64 Credential Provider DLL (requires Visual Studio Build Tools / MSVC + Windows SDK)
.\src\MultiAdAuth.CredentialProvider\build.bat
```

### Installation on a Target Windows Machine (as Administrator)
```powershell
# 1. Install and start the privileged policy service
.\src\MultiAdAuth.Service\bin\Debug\net10.0-windows\MultiAdAuth.Service.exe --install

# 2. Add an untrusted AD profile in the user session (with optional Split-DNS for workgroups/VPNs)
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe add --upn max@corp-b.local --dns 10.20.0.10 --kdc dc01.corp-b.local
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe test-sso https://app.corp-b.local
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe tickets

# 3. Optional: Configure selectable domains and register the Windows Lockscreen Credential Provider
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen domains corp-b.local,ad1.lab
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen install
```
*(To uninstall: `multiad.exe lockscreen uninstall` and `MultiAdAuth.Service.exe --uninstall`.)*

---

<a name="deutsch"></a>
## 🇩🇪 Deutsch

**MultiADAuth** ist ein leichtgewichtiger Windows-Agent + privilegierter Windows-Dienst + nativer Windows Credential Provider auf Basis von **.NET 10** und **C++17**. Damit können sich sowohl **domain-gejointe** als auch **nicht-domain-gejointe (Workgroup-/Standalone-)** Windows-Clients und -Server **automatisch und ohne AD-Trust** per SSO (Kerberos, NTLM/Credential Manager, HTTP Negotiate, SMB, WinRM und RDP) gegen beliebige Active-Directory-Domänen authentifizieren – vollständig kompatibel mit **Credential Guard** und **LSA Protection (`RunAsPPL`)**, da keine eigene DLL in `lsass.exe` geladen wird.

### Funktionsumfang
- **Automatische Ressourcen- & UPN-Erkennung:** Extrahiert Zielhosts aus URLs, UNC-Pfaden (`\\server\share`), SPNs (`HTTP/...`, `cifs/...`, `MSSQLSvc/...`), UPNs sowie FQDNs und ordnet sie dem passenden AD-Profil zu.
- **Kerberos- & CredMan-SSO ohne Trust:**
  - Pflegt `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm` und `Domains\<REALM>` (`KdcNames` / `KdcProxyServer`).
  - Injiziert AD-Credentials über `LsaCallAuthenticationPackage` (`KerbAddExtraCredentialsMessage`) direkt in die aktive Windows-LSA-Logon-Session.
  - Synchronisiert session-gebundene Fallback-Ziele (`*.domain`, `domain`, `TERMSRV/<host>`) in den Windows Credential Manager (`CredWriteW`).
- **Workgroup- & Standalone-Unterstützung:** Erkennt automatisch Workgroup vs. Domain-Join (`NetGetJoinInformation`) und konfiguriert bei Bedarf NRPT Split-DNS (`DnsPolicyConfig`), Intranet-`ZoneMap\Domains`, WinRM `trusted_hosts` sowie optionale RDP-CredSSP-Delegierung (`TERMSRV/*`).
- **Browser-SSO:** Pflegt `AuthServerAllowlist` & `AuthNegotiateDelegateAllowlist` für Microsoft Edge und Google Chrome unter Beibehaltung bestehender Firmen-GPOs.
- **Windows-Lockscreen-Anmeldung (`MultiAdAuth.CredentialProvider.dll`):** Natives C++ x64 COM-Modul für den Windows-Anmelde-/Sperrbildschirm (`LogonUI.exe`) mit Domänen-Auswahl und freier Domänen-Eingabe. Prüft Zugangsdaten live per LDAP(S) gegen das gewählte AD, mappt oder erstellt automatisch ein deterministisches lokales Shadow-Konto (`ma_<user>_<hash>`) und übergibt die AD-Credentials per One-Time-Handoff an `MultiAdAuth.Agent` für sofortiges Desktop-SSO.
- **Zweisprachig (Deutsch / Englisch):** Automatische Erkennung der Windows-UI-Sprache sowie Live-Umschaltung im Tray-Agent (`Sprache / Language`), `--lang de|en` in der CLI und optional `HKLM\SOFTWARE\MultiAdAuth\Lockscreen\Language` (`de` / `en`) für den Lockscreen.

### Projektstruktur
| Komponente | Beschreibung |
|---|---|
| `src/MultiAdAuth.Core` | DPAPI-Vault, DNS-SRV-Discovery, RoutingMatcher, LSA-Kerberos- & CredMan-Interop, DE/EN-Lokalisierung |
| `src/MultiAdAuth.Service` | `LocalSystem`-Windows-Dienst für Kerberos-, NRPT-, Browser-/Workgroup-Policies, LDAP-AD-Logon-Prüfung, lokales Shadow-Provisioning & One-Time-Handoff |
| `src/MultiAdAuth.Agent` | User-Session Tray-Anwendung mit DE/EN-Umschaltung, Profilverwaltung, Ticket-Anzeige und Auto-Refresh bei Unlock/VPN |
| `src/MultiAdAuth.Cli` | `multiad.exe` CLI für Discovery, Einrichtung, Routing-Prüfung, Ticket-Cache (`klist`), Diagnose & Lockscreen-Verwaltung |
| `src/MultiAdAuth.CredentialProvider` | Native C++ x64 COM-DLL für den Windows-Anmelde-/Sperrbildschirm |
| `tests/MultiAdAuth.Tests` | xUnit-Testsuite |
| `lab/` | Isoliertes Docker-Testlab (2 nicht vertrauenswürdige Samba-AD-DCs + Windows-10-Enterprise-VM) |

### Build & Tests
```powershell
# 1. .NET-10-Solution bauen & testen
dotnet build MultiAdAuth.slnx
dotnet test MultiAdAuth.slnx

# 2. Native x64 Credential-Provider-DLL kompilieren (benötigt Visual Studio Build Tools / MSVC + Windows SDK)
.\src\MultiAdAuth.CredentialProvider\build.bat
```

### Einrichtung auf einem Zielsystem (als Administrator)
```powershell
# 1. Privilegierten Windows-Dienst installieren & starten
.\src\MultiAdAuth.Service\bin\Debug\net10.0-windows\MultiAdAuth.Service.exe --install

# 2. Fremdes AD im Benutzerkontext verknüpfen (bei Workgroup/VPN optional mit --dns / --kdc)
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe add --upn max@corp-b.local --dns 10.20.0.10 --kdc dc01.corp-b.local
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe test-sso https://app.corp-b.local
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe tickets

# 3. Optional: Domänen für den Lockscreen setzen & Credential Provider registrieren
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen domains corp-b.local,ad1.lab
.\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen install
```
*(Rückbau jederzeit über `multiad.exe lockscreen uninstall` und `MultiAdAuth.Service.exe --uninstall`.)*
