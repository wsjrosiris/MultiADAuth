# Multi-AD Authentication Agent (Windows, .NET 10)

Ein leichtgewichtiger Windows-Agent + privilegierter Windows-Dienst, mit dem sich sowohl **domain-gejointe** als auch **nicht-domain-gejointe (Workgroup-/Standalone-)** Windows-Clients und -Server **automatisch und ohne AD-Trust** per SSO (Kerberos + NTLM/CredMan + Browser Negotiate + WinRM + RDP) gegen beliebige Active-Directory-Domänen authentifizieren können.

Vollständig kompatibel mit **Credential Guard** und **LSA Protection (`RunAsPPL`)**, da keine eigene DLL in `lsass.exe` geladen wird.

## Architektur

1. **`MultiAdAuth.Core`**
   - `DpapiVault`: Verschlüsselt hinterlegte Fremd-AD-Credentials pro Benutzer mit Windows DPAPI (`DataProtectionScope.CurrentUser`) unter `%LocalAppData%\MultiAdAuth\vault.json`.
   - `AdDiscoveryService`: Ermittelt anhand von UPN oder Ziel-FQDN automatisch Realm, KDC-Endpoints (`_kerberos._tcp.<domain>`) und LDAP-DCs über `dnsapi.dll`.
   - `RoutingMatcher`: Löst URLs, UNC-Pfade (`\\server\share`), SPNs und FQDNs gegen konfigurierte Host-Patterns auf.
   - `LsaKerberosManager`: Injiziert zusätzliche Kerberos-Credentials per `LsaCallAuthenticationPackage` (`KerbAddExtraCredentialsMessage`) direkt in die aktive LSA-Logon-Session und liest den Live-Ticket-Cache (`KerbQueryTicketCacheEx3Message`).
   - `CredentialManagerSync`: Synchronisiert session-gebundene Fallback-Ziele (`*.domain`, `TERMSRV/*.domain`, `HTTP/...`, `cifs/...`) in den Windows Credential Manager (`CredWriteW`).

2. **`MultiAdAuth.Service`** (läuft als `LocalSystem` Windows-Dienst)
   - Pflegt `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\HostToRealm` & `Domains\<REALM>` (`KdcNames` / `KdcProxyServer`).
   - Pflegt `AuthServerAllowlist` & `AuthNegotiateDelegateAllowlist` für Microsoft Edge und Google Chrome.
   - Pflegt optional Split-DNS-Regeln in der Windows NRPT (`DnsPolicyConfig`).
   - Pflegt Workgroup-Protokollregeln über `WorkgroupProtocolConfigurator`: Intranet-`ZoneMap\Domains`, WinRM Client `trusted_hosts` sowie optional CredSSP-Delegierung (`TERMSRV/*`) für RDP.
   - Verfolgt alle selbst gesetzten Einträge unter `HKLM\SOFTWARE\MultiAdAuth\ManagedState`, sodass bestehende Firmen-GPOs unangetastet bleiben und sauber zurückgerollt werden können.

3. **`MultiAdAuth.Agent`** (User-Session Tray-Anwendung)
   - Läuft im Benutzerkontext, spielt Credentials nach Login, Session-Unlock und Netzwerk-/VPN-Wechsel automatisch wieder ein und bietet eine Status-/Ticket-Oberfläche.

4. **`MultiAdAuth.Cli`** (`multiad.exe`)
   - Kommandozeilenwerkzeug für Discovery, Einrichtung, Lockscreen-Steuerung, Ticket-Inspektion und End-to-End-Diagnose.

5. **`MultiAdAuth.CredentialProvider`** (`MultiAdAuth.CredentialProvider.dll`, natives C++ x64 COM-Modul)
   - Zeigt auf dem Windows-Anmelde-/Sperrbildschirm die Kachel **„Multi-AD Anmeldung“** mit Domänen-Auswahl (inkl. freier Domänen-Eingabe).
   - Prüft die Zugangsdaten über `MultiAdAuth.Service` live gegen die gewählte AD-Domäne (LDAP(S)-Bind), meldet den Benutzer auf das zugeordnete oder automatisch angelegte lokale Shadow-Konto an und übergibt per One-Time-Handoff die AD-Credentials an `MultiAdAuth.Agent` für sofortiges SSO.

## Build & Tests

```powershell
dotnet build MultiAdAuth.slnx
dotnet test MultiAdAuth.slnx
```

## Einrichtung auf einem Zielsystem

1. **System-Dienst installieren (als Administrator):**
   ```powershell
   .\src\MultiAdAuth.Service\bin\Debug\net10.0-windows\MultiAdAuth.Service.exe --install
   ```
   *(Deinstallation: `--uninstall`, interaktiver Testlauf: `--console`)*

2. **Fremdes AD verknüpfen (im Benutzerkontext):**
   ```powershell
   multiad discover max@corp-b.local
   multiad add --upn max@corp-b.local
   multiad test-sso https://intranet.corp-b.local
   multiad tickets
   ```

3. **Tray-Agent starten:**
   `MultiAdAuth.Agent.exe` starten (z. B. über Autostart / Scheduled Task bei Benutzeranmeldung).

4. **Optional: Windows Lockscreen-Anmeldung (Credential Provider) kompilieren & registrieren:**
   ```powershell
   .\src\MultiAdAuth.CredentialProvider\build.bat
   .\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen domains corp-b.local,corp-c.de
   # Als Administrator:
   .\src\MultiAdAuth.Cli\bin\Debug\net10.0-windows\multiad.exe lockscreen install
   ```
   *(Deinstallation als Administrator: `multiad.exe lockscreen uninstall`)*
