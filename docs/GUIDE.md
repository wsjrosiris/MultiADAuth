# MultiADAuth — User & Admin Guide (EN / DE)

[English](#english) | [Deutsch](#deutsch)

---

<a name="english"></a>
## 🇬🇧 English Step-by-Step Guide

### 1. How It Works (Architecture)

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

1. **System Service (`MultiAdAuth.Service`)** runs as `LocalSystem` and configures:
   - Kerberos `HostToRealm\SpnMappings` and `Domains\<REALM>\KdcNames` / `KdcProxyServer`
   - Edge & Chrome `AuthServerAllowlist` / `AuthNegotiateDelegateAllowlist`
   - Optional Windows NRPT Split-DNS rules (`DnsPolicyConfig`)
   - Workgroup protocols (`ZoneMap\Domains` Intranet zone, WinRM `trusted_hosts`, optional RDP CredSSP)
2. **User Agent (`MultiAdAuth.Agent`)** runs in the user's session:
   - Stores AD credentials encrypted per user via Windows **DPAPI** (`%LocalAppData%\MultiAdAuth\vault.json`)
   - Injects Kerberos extra credentials into the active LSA logon session (`KerbAddExtraCredentialsMessage`) and session targets into Credential Manager (`CredWriteW`)
   - Automatically refreshes after Windows unlock and network/VPN changes
3. **Lockscreen Credential Provider (`MultiAdAuth.CredentialProvider.dll`)** runs on the Windows sign-in/lock screen (`LogonUI.exe`):
   - Displays a **Multi-AD Sign-in** tile with an AD domain dropdown (and manual domain input)
   - Verifies credentials live via LDAP(S) against the selected AD DC
   - Maps or provisions a local Windows shadow account (`ma_<user>_<hash>`) and hands off the AD credentials securely to `MultiAdAuth.Agent` so SSO is active immediately on desktop sign-in.

---

### 2. Installation

#### Option A: Build from Source
```powershell
dotnet build MultiAdAuth.slnx
.\src\MultiAdAuth.CredentialProvider\build.bat
```

#### Option B: Deploy Binaries to Target Client/Server (as Administrator)
```powershell
# 1. Install and start the Windows Service
.\MultiAdAuth.Service.exe --install

# 2. Optional: Set selectable AD domains on the Windows Lockscreen & register Credential Provider
.\multiad.exe lockscreen domains corp-b.local,ad1.lab
.\multiad.exe lockscreen install --dll "C:\Program Files\MultiAdAuth\MultiAdAuth.CredentialProvider.dll" --agent "C:\Program Files\MultiAdAuth\MultiAdAuth.Agent.exe"
```

---

### 3. Adding & Using an Untrusted AD (GUI or CLI)

#### Via WPF Tray Agent (`MultiAdAuth.Agent.exe`)
1. Launch `MultiAdAuth.Agent.exe` (system tray shield icon).
2. Double-click the tray icon to open the Fluent UI dashboard (toggle **Light/Dark** mode or switch **DE | EN** live in the top-right header bar).
3. Click **+ Add Active Directory**, enter the UPN (e.g. `max.mustermann@corp-b.local`), click **Auto-Discovery** (resolves Kerberos Realm and KDCs via DNS SRV), enter the password, and click **Save & Synchronize**.
4. For **Workgroup / VPN clients** whose default DNS cannot resolve the private AD domain, enter the AD DNS server IP under **Split-DNS Servers** and enable the **NRPT Split-DNS (Workgroup / VPN)** toggle.
5. Existing profiles can be **paused/resumed** via the toggle switch, **edited**, or **tested** live in the **Automatic Resource & UPN Routing** bar; view live Kerberos tickets and system/Lockscreen health in the left navigation tabs.

![Multi-AD Agent Status (English)](images/agent-status-en.png)

#### Via CLI (`multiad.exe`)
```powershell
# Discover AD Realm & KDC reachability
multiad.exe discover max@corp-b.local

# Add untrusted AD profile (Workgroup example with Split-DNS + explicit KDC)
multiad.exe add --upn max@corp-b.local --dns 172.28.0.11 --kdc dc2.corp-b.local

# Verify routing, DNS/KDC, HKLM policies, LSA cache, and CredMan
multiad.exe test-sso https://app.corp-b.local

# Inspect live Kerberos tickets (equivalent to klist)
multiad.exe tickets
```

---

### 4. Signing in from the Windows Lockscreen

1. On the Windows logon/lock screen, select the **Multi-AD Sign-in** tile in the bottom-left list.
2. Pick the target AD domain from the dropdown (or select **Other domain (enter manually)...**).
3. Enter your AD username (or UPN) and AD password and press Enter.
4. Windows logs you into your mapped/shadow local desktop profile and automatically activates Kerberos + CredMan + Browser SSO for that AD.

![Windows Lockscreen Multi-AD Sign-in](images/lockscreen-en.png)

---

### 5. Troubleshooting

| Symptom | Check / Command | Resolution |
|---|---|---|
| Service unreachable | `multiad.exe status` | Ensure `MultiAdAuthService` is running (`sc query MultiAdAuthService`) |
| DNS / KDC unreachable on Workgroup PC | `multiad.exe discover <domain>` | Add `--dns <AD-DNS-IP>` (enables NRPT) and/or `--kdc <dc-fqdn>` |
| Browser still prompts for login | `multiad.exe status` | Check `Browser-Allow` (`AuthServerAllowlist`) and restart Edge/Chrome |
| Lockscreen tile not visible | `multiad.exe lockscreen status` | Run `multiad.exe lockscreen install` as Administrator |
| Lockscreen domain rejected (`not allowed`) | `multiad.exe lockscreen status` | Add the domain via `multiad.exe lockscreen domains ...` as Administrator (or set `AllowArbitraryDomains=1` under `HKLM\SOFTWARE\MultiAdAuth\Lockscreen` if manual unlisted domains are desired) |

---

<a name="deutsch"></a>
## 🇩🇪 Deutsche Schritt-für-Schritt-Anleitung

### 1. Funktionsweise (Architektur)

```mermaid
flowchart LR
    App["App / Browser / SMB / RDP / WinRM"] -->|"1. SSPI Negotiate / Kerberos"| WinLsa["Windows LSA (kerberos.dll & CredMan)"]
    WinLsa -->|"2. HostToRealm + KdcNames"| Reg["HKLM Kerberos- & Browser-Policies"]
    WinLsa -->|"3. TGT / TGS-Anfrage"| KDC["Fremder AD KDC (Port 88 / KDC Proxy)"]
    Agent["MultiAdAuth.Agent (User-Session)"] -->|"4. KerbAddExtraCredentials & CredWriteW"| WinLsa
    Agent -->|"5. Named Pipe IPC"| Svc["MultiAdAuth.Service (LocalSystem)"]
    Svc --> Reg
    Lock["MultiAdAuth.CredentialProvider.dll (LogonUI)"] -->|"6. LDAPS-Prüfung + Shadow-Mapping"| Svc
```

1. **System-Dienst (`MultiAdAuth.Service`)** läuft als `LocalSystem` und verwaltet:
   - Kerberos `HostToRealm\SpnMappings` sowie `Domains\<REALM>\KdcNames` / `KdcProxyServer`
   - Edge & Chrome `AuthServerAllowlist` / `AuthNegotiateDelegateAllowlist`
   - Optionale Windows-NRPT-Split-DNS-Regeln (`DnsPolicyConfig`)
   - Workgroup-Protokolle (`ZoneMap\Domains` Intranet-Zone, WinRM `trusted_hosts`, optional RDP CredSSP)
2. **Benutzer-Agent (`MultiAdAuth.Agent`)** läuft in der Benutzersitzung:
   - Speichert AD-Zugangsdaten pro Benutzer verschlüsselt per Windows **DPAPI** (`%LocalAppData%\MultiAdAuth\vault.json`)
   - Injiziert Kerberos-Extra-Credentials direkt in die aktive LSA-Logon-Session (`KerbAddExtraCredentialsMessage`) und Fallback-Ziele in den Credential Manager (`CredWriteW`)
   - Aktualisiert automatisch beim Entsperren (Unlock) sowie bei Netzwerk-/VPN-Wechseln
3. **Lockscreen Credential Provider (`MultiAdAuth.CredentialProvider.dll`)** läuft auf dem Windows-Anmelde-/Sperrbildschirm (`LogonUI.exe`):
   - Zeigt die Kachel **Multi-AD Anmeldung** mit AD-Domänen-Dropdown (und manueller Eingabe)
   - Prüft Zugangsdaten live per LDAP(S) gegen den gewählten AD-DC
   - Mappt oder erstellt automatisch ein lokales Shadow-Konto (`ma_<user>_<hash>`) und übergibt die AD-Credentials per One-Time-Handoff an `MultiAdAuth.Agent`, sodass nach dem Desktop-Start sofort SSO aktiv ist.

---

### 2. Installation

#### Schritt A: Kompilieren
```powershell
dotnet build MultiAdAuth.slnx
.\src\MultiAdAuth.CredentialProvider\build.bat
```

#### Schritt B: Auf Client oder Server einrichten (als Administrator)
```powershell
# 1. Windows-Dienst installieren & starten
.\MultiAdAuth.Service.exe --install

# 2. Optional: Domänen für den Windows-Lockscreen setzen & Credential Provider registrieren
.\multiad.exe lockscreen domains corp-b.local,ad1.lab
.\multiad.exe lockscreen install --dll "C:\Program Files\MultiAdAuth\MultiAdAuth.CredentialProvider.dll" --agent "C:\Program Files\MultiAdAuth\MultiAdAuth.Agent.exe"
```

---

### 3. Fremdes AD verknüpfen & SSO nutzen (GUI oder CLI)

#### Über den WPF Tray-Agent (`MultiAdAuth.Agent.exe`)
1. `MultiAdAuth.Agent.exe` starten (Schild-Symbol im Infobereich).
2. Per Doppelklick das Fluent-Dashboard öffnen (rechts oben in der Kopfzeile lassen sich **Hell/Dunkel-Theme** sowie die Sprache **DE | EN** live umschalten).

![Multi-AD Agent Status (Deutsch)](images/agent-status-de.png)

3. Auf **+ AD verknüpfen** klicken, UPN eingeben (z. B. `max.mustermann@corp-b.local`), auf **Auto-Discovery** klicken (ermittelt Realm & KDCs per DNS SRV), Passwort eingeben und mit **Speichern & Synchronisieren** übernehmen.
4. Auf **Workgroup- / VPN-Clients**, deren Standard-DNS die interne AD-Domäne nicht kennt, unter **Split-DNS Server** die IP des AD-DNS angeben und den Schalter **NRPT Split-DNS (Workgroup / VPN)** aktivieren.
5. Bestehende Profile können direkt auf der Karte **pausiert/aktiviert**, **bearbeitet** oder über **Testen** geprüft werden; über das linke Menü stehen zusätzlich der **Kerberos-Ticket-Cache** und **Diagnose & SSO** zur Verfügung.

![AD hinzufügen Dialog (Deutsch)](images/agent-add-de.png)

#### Über die CLI (`multiad.exe`)
```powershell
# AD-Realm & KDC-Erreichbarkeit prüfen
multiad.exe discover max@corp-b.local

# Fremdes AD hinzufügen (Workgroup-Beispiel mit Split-DNS & explizitem KDC)
multiad.exe add --upn max@corp-b.local --dns 172.28.0.11 --kdc dc2.corp-b.local

# Routing, DNS/KDC, HKLM-Policies, LSA-Cache & CredMan prüfen
multiad.exe test-sso https://app.corp-b.local

# Aktive Kerberos-Tickets anzeigen (wie klist)
multiad.exe tickets
```

---

### 4. Anmeldung direkt am Windows-Lockscreen

1. Auf dem Windows-Anmelde-/Sperrbildschirm unten links **Multi-AD Anmeldung** auswählen.
2. Im Dropdown die gewünschte AD-Domäne wählen (oder **Andere Domäne (manuell eingeben)...**).
3. AD-Benutzername (bzw. UPN) und AD-Passwort eingeben und bestätigen.
4. Windows meldet das zugeordnete/erstellte lokale Konto an und aktiviert über den `MultiAdAuth.Agent` automatisch das SSO für das gewählte AD.

![Windows Lockscreen Multi-AD Anmeldung](images/lockscreen-en.png)

---

### 5. Fehlerdiagnose (Troubleshooting)

| Problem | Prüfung / Befehl | Lösung |
|---|---|---|
| Service nicht erreichbar | `multiad.exe status` | Prüfen, ob `MultiAdAuthService` läuft (`sc query MultiAdAuthService`) |
| DNS / KDC auf Workgroup-PC nicht erreichbar | `multiad.exe discover <domain>` | `--dns <AD-DNS-IP>` (aktiviert NRPT) und/oder `--kdc <dc-fqdn>` angeben |
| Browser fragt trotzdem nach Login | `multiad.exe status` | `Browser-Allow` (`AuthServerAllowlist`) prüfen und Edge/Chrome neu starten |
| Kachel im Lockscreen fehlt | `multiad.exe lockscreen status` | `multiad.exe lockscreen install` als Administrator ausführen |
| Lockscreen-Domäne abgelehnt | `multiad.exe lockscreen status` | Domäne per `multiad.exe lockscreen domains ...` freigeben (oder `AllowArbitraryDomains=1` unter `HKLM\SOFTWARE\MultiAdAuth\Lockscreen` setzen, falls beliebige Domänen erlaubt sein sollen) |
