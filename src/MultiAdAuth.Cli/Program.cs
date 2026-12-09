using System.Text;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
{
    PrintHelp();
    return 0;
}

var command = args[0].ToLowerInvariant();
var rest = args[1..];

var vault = new DpapiVault();
var lsa = new LsaKerberosManager();
var credMan = new CredentialManagerSync();
var discovery = new AdDiscoveryService();
var coordinator = new MultiAdSyncCoordinator(vault, lsa, credMan);

return command switch
{
    "discover" => await CmdDiscoverAsync(rest, discovery),
    "resolve" => CmdResolve(rest, vault),
    "add" => await CmdAddAsync(rest, vault, discovery, coordinator),
    "list" => CmdList(vault),
    "remove" => await CmdRemoveAsync(rest, vault, coordinator),
    "sync" => await CmdSyncAsync(coordinator),
    "tickets" => CmdTickets(lsa),
    "status" => await CmdStatusAsync(vault),
    "purge" => CmdPurge(coordinator),
    "test-sso" => await CmdTestSsoAsync(rest, vault, discovery, lsa, credMan),
    "lockscreen" => await CmdLockscreenAsync(rest),
    _ => UnknownCommand(command)
};

static void PrintHelp()
{
    Console.WriteLine("""
        Multi-AD Authentication CLI (multiad)
        =====================================
        Verwendung:
          multiad discover <upn-oder-fqdn>       Sucht AD-Realm & KDCs via DNS SRV
          multiad resolve <url|unc|fqdn|spn>     Zeigt welches AD-Profil greift
          multiad add --upn <user@domain> [...]  Fügt AD-Konto hinzu (DPAPI) & synct
          multiad list                           Listet konfigurierte AD-Profile
          multiad remove <upn-oder-realm>        Entfernt Profil, Tickets & Routing
          multiad sync                           Synchronisiert Service, LSA & CredMan
          multiad tickets                        Zeigt Kerberos Ticket-Cache (klist)
          multiad status                         Status von Windows-Service & Agent
          multiad purge                          Entfernt aktive Session-Tickets/Creds
          multiad test-sso <ziel>                Vollständige Diagnose für URL/UNC/FQDN
          multiad lockscreen <status|domains|install|uninstall>
                                                 Verwaltet Windows Lockscreen-Anmeldung

        Optionen für 'add':
          --upn <user@domain>       UPN oder DOMAIN\user (Pflicht)
          --name <anzeigename>      Optionaler Name
          --realm <REALM>           Expliziter Kerberos Realm (sonst Auto-Discovery)
          --domain <dns-domain>     Explizite DNS-Domäne
          --patterns <p1,p2>        Host-Patterns (Standard: *.<domain>,<domain>)
          --kdc <host1,host2>       Explizite KDC-Server
          --kdc-proxy <https-url>   HTTPS KDC Proxy URL
          --dns <ip1,ip2>           DNS-Server für NRPT Split-DNS
          --nrpt                    NRPT Split-DNS-Regeln aktivieren
          --no-kerb                 LSA Kerberos-Injection deaktivieren
          --no-credman              Credential-Manager-Sync deaktivieren
          --no-browser              Edge/Chrome Allowlist deaktivieren
          --no-zonemap              Internet-Intranet-ZoneMap deaktivieren
          --no-winrm                WinRM TrustedHosts deaktivieren
          --credssp                 RDP CredSSP-Delegierung (TERMSRV/*) aktivieren
          --password-stdin          Passwort von stdin lesen (für Automation)
        """);
}

static int UnknownCommand(string cmd)
{
    Console.Error.WriteLine($"Unbekannter Befehl: '{cmd}'. Nutze 'multiad --help'.");
    return 1;
}

static async Task<int> CmdDiscoverAsync(string[] args, AdDiscoveryService discovery)
{
    if (args.Length == 0)
    {
        Console.Error.WriteLine("Verwendung: multiad discover <upn-oder-fqdn>");
        return 1;
    }

    var res = await discovery.DiscoverAsync(args[0]);
    Console.WriteLine($"Eingabe:          {res.QueryInput}");
    Console.WriteLine($"Ermittelte Domäne:{res.CandidateDomain}");
    Console.WriteLine($"Kerberos Realm:   {res.Realm}");
    Console.WriteLine($"Patterns:         {string.Join(", ", res.SuggestedHostPatterns)}");

    Console.WriteLine("KDC Endpoints:");
    if (res.KdcEndpoints.Count == 0)
        Console.WriteLine("  (keine DNS SRV-Einträge gefunden)");
    else
        foreach (var k in res.KdcEndpoints)
            Console.WriteLine($"  - {k.Host}:{k.Port} (Prio {k.Priority}, Weight {k.Weight}) -> {(k.IsReachable ? "ERREICHBAR" : "NICHT ERREICHBAR")}");

    Console.WriteLine("LDAP Endpoints:");
    if (res.LdapEndpoints.Count == 0)
        Console.WriteLine("  (keine DNS SRV-Einträge gefunden)");
    else
        foreach (var l in res.LdapEndpoints)
            Console.WriteLine($"  - {l.Host}:{l.Port} -> {(l.IsReachable ? "ERREICHBAR" : "NICHT ERREICHBAR")}");

    foreach (var d in res.Diagnostics)
        Console.WriteLine($"Info: {d}");

    return res.Success ? 0 : 2;
}

static int CmdResolve(string[] args, DpapiVault vault)
{
    if (args.Length == 0)
    {
        Console.Error.WriteLine("Verwendung: multiad resolve <url|unc|fqdn|spn>");
        return 1;
    }

    var target = args[0];
    var host = RoutingMatcher.ExtractTargetHost(target);
    var match = RoutingMatcher.ResolveBestMatch(target, vault.GetAllProfiles());

    Console.WriteLine($"Ziel-Eingabe:  {target}");
    Console.WriteLine($"Extrah. Host:  {host}");
    if (match is null)
    {
        Console.WriteLine("Ergebnis:      Kein Fremd-AD-Match → Windows nutzt primäre Domain.");
        return 0;
    }

    Console.WriteLine($"Treffer-AD:    {match.Profile.DisplayName} ({match.Profile.Realm})");
    Console.WriteLine($"Identität:     {match.Profile.Upn}");
    Console.WriteLine($"Pattern:       {match.MatchedPattern} (Score {match.SpecificityScore})");
    return 0;
}

static async Task<int> CmdAddAsync(
    string[] args,
    DpapiVault vault,
    AdDiscoveryService discovery,
    MultiAdSyncCoordinator coordinator)
{
    var opts = ParseOptions(args);
    if (!opts.TryGetValue("--upn", out var upn) || string.IsNullOrWhiteSpace(upn))
    {
        Console.Error.WriteLine("Fehler: --upn <user@domain> ist erforderlich.");
        return 1;
    }

    var (_, parsedDomain) = AdProfile.ParseIdentity(upn, opts.GetValueOrDefault("--domain"));
    var disc = await discovery.DiscoverAsync(upn);

    var dnsDomain = opts.GetValueOrDefault("--domain")
        ?? (!string.IsNullOrWhiteSpace(disc.CandidateDomain) ? disc.CandidateDomain : parsedDomain.ToLowerInvariant());
    var realm = (opts.GetValueOrDefault("--realm")
        ?? (!string.IsNullOrWhiteSpace(disc.Realm) ? disc.Realm : dnsDomain.ToUpperInvariant())).ToUpperInvariant();

    var patterns = opts.TryGetValue("--patterns", out var rawPat) && !string.IsNullOrWhiteSpace(rawPat)
        ? SplitCsv(rawPat)
        : [$"*.{dnsDomain}", dnsDomain];

    var kdcs = opts.TryGetValue("--kdc", out var rawKdc) && !string.IsNullOrWhiteSpace(rawKdc)
        ? SplitCsv(rawKdc)
        : disc.KdcEndpoints.Select(k => k.Host).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    var dnsServers = opts.TryGetValue("--dns", out var rawDns) && !string.IsNullOrWhiteSpace(rawDns)
        ? SplitCsv(rawDns)
        : [];

    string password;
    if (args.Contains("--password-stdin", StringComparer.OrdinalIgnoreCase))
    {
        password = (await Console.In.ReadLineAsync()) ?? string.Empty;
    }
    else
    {
        Console.Write($"Passwort für {upn}: ");
        password = ReadPasswordMasked();
        Console.WriteLine();
    }

    if (string.IsNullOrEmpty(password))
    {
        Console.Error.WriteLine("Fehler: Passwort darf nicht leer sein.");
        return 1;
    }

    var profile = new AdProfile
    {
        DisplayName = opts.GetValueOrDefault("--name") ?? realm,
        Upn = upn.Trim(),
        Realm = realm,
        DnsDomain = dnsDomain.Trim().ToLowerInvariant(),
        HostPatterns = patterns,
        KdcAddresses = kdcs,
        KdcProxyUrl = opts.GetValueOrDefault("--kdc-proxy"),
        DnsServers = dnsServers,
        EnableKerberosInjection = !args.Contains("--no-kerb", StringComparer.OrdinalIgnoreCase),
        EnableCredentialManagerSync = !args.Contains("--no-credman", StringComparer.OrdinalIgnoreCase),
        EnableBrowserAllowlist = !args.Contains("--no-browser", StringComparer.OrdinalIgnoreCase),
        EnableZoneMap = !args.Contains("--no-zonemap", StringComparer.OrdinalIgnoreCase),
        EnableWinRmTrustedHosts = !args.Contains("--no-winrm", StringComparer.OrdinalIgnoreCase),
        EnableCredSspDelegation = args.Contains("--credssp", StringComparer.OrdinalIgnoreCase),
        EnableNrpt = args.Contains("--nrpt", StringComparer.OrdinalIgnoreCase) || dnsServers.Count > 0
    };

    vault.SaveProfile(profile, password);
    Console.WriteLine($"Profil '{profile.Upn}' (Realm {profile.Realm}) im DPAPI-Vault gespeichert.");

    var report = await coordinator.SyncAllAsync();
    PrintSyncReport(report);
    return 0;
}

static int CmdList(DpapiVault vault)
{
    var profiles = vault.GetAllProfiles();
    if (profiles.Count == 0)
    {
        Console.WriteLine("Keine fremden AD-Profile konfiguriert.");
        return 0;
    }

    foreach (var p in profiles)
    {
        Console.WriteLine($"- [{(p.Enabled ? "AKTIV" : "AUS")}] {p.DisplayName}");
        Console.WriteLine($"    UPN:      {p.Upn}");
        Console.WriteLine($"    Realm:    {p.Realm} (DNS: {p.DnsDomain})");
        Console.WriteLine($"    Patterns: {string.Join(", ", p.HostPatterns)}");
        if (p.KdcAddresses.Count > 0)
            Console.WriteLine($"    KDCs:     {string.Join(", ", p.KdcAddresses)}");
        if (!string.IsNullOrWhiteSpace(p.KdcProxyUrl))
            Console.WriteLine($"    KDCProxy: {p.KdcProxyUrl}");
        if (p.DnsServers.Count > 0)
            Console.WriteLine($"    DNS/NRPT: {string.Join(", ", p.DnsServers)} (NRPT={p.EnableNrpt})");
    }
    return 0;
}

static async Task<int> CmdRemoveAsync(string[] args, DpapiVault vault, MultiAdSyncCoordinator coordinator)
{
    if (args.Length == 0)
    {
        Console.Error.WriteLine("Verwendung: multiad remove <upn-oder-realm>");
        return 1;
    }

    var profile = vault.FindProfileByUpnOrRealm(args[0]);
    if (profile is null)
    {
        Console.Error.WriteLine($"Kein Profil für '{args[0]}' gefunden.");
        return 1;
    }

    var (_, msg) = await coordinator.RemoveProfileCompletelyAsync(profile.Id);
    Console.WriteLine(msg);
    return 0;
}

static async Task<int> CmdSyncAsync(MultiAdSyncCoordinator coordinator)
{
    var report = await coordinator.SyncAllAsync();
    PrintSyncReport(report);

    // Notify running tray agent if present
    await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.TriggerSync });
    return 0;
}

static int CmdTickets(LsaKerberosManager lsa)
{
    var tickets = lsa.QueryTicketCache();
    if (tickets.Count == 0)
    {
        Console.WriteLine("Keine Kerberos-Tickets im aktuellen Session-Cache.");
        return 0;
    }

    Console.WriteLine($"Aktuelle LSA Kerberos-Tickets ({tickets.Count}):");
    foreach (var t in tickets.OrderByDescending(x => x.IsTgt).ThenBy(x => x.ServerRealm))
    {
        Console.WriteLine($"  Client: {t.ClientName}@{t.ClientRealm}");
        Console.WriteLine($"  Server: {t.ServerName}@{t.ServerRealm}");
        Console.WriteLine($"  Gültig: {t.StartTimeUtc.LocalDateTime:yyyy-MM-dd HH:mm} -> {t.EndTimeUtc.LocalDateTime:yyyy-MM-dd HH:mm} {(t.IsExpired ? "[ABGELAUFEN]" : "")}");
        if (!string.IsNullOrWhiteSpace(t.KdcCalled))
            Console.WriteLine($"  KDC:    {t.KdcCalled}");
        Console.WriteLine();
    }
    return 0;
}

static async Task<int> CmdStatusAsync(DpapiVault vault)
{
    var joinInfo = MachineJoinInfo.Detect();
    Console.WriteLine($"Computer-Status:  {joinInfo.DisplayLabel}");
    Console.WriteLine($"Vault-Datei:      {vault.VaultFilePath}");
    Console.WriteLine($"Profile:          {vault.GetAllProfiles().Count}");

    var svc = await IpcClient.SendServiceRequestAsync(new ServiceRequest { Command = ServiceCommand.GetStatus });
    Console.WriteLine($"Windows-Service:  {(svc.Success ? "LÄUFT" : "NICHT ERREICHBAR")} ({svc.Message})");
    if (svc.Status is not null)
    {
        Console.WriteLine($"  Realms:         {string.Join(", ", svc.Status.ManagedRealms)}");
        Console.WriteLine($"  SPN-Mappings:   {string.Join(", ", svc.Status.ManagedHostMappings)}");
        Console.WriteLine($"  Browser-Allow:  {string.Join(", ", svc.Status.ManagedBrowserAllowlistEntries)}");
        Console.WriteLine($"  ZoneMap-Intran: {string.Join(", ", svc.Status.ManagedZoneMapDomains)}");
        Console.WriteLine($"  WinRM-Trusted:  {string.Join(", ", svc.Status.ManagedWinRmTrustedHosts)}");
        Console.WriteLine($"  NRPT-Regeln:    {string.Join(", ", svc.Status.ManagedNrptRules)}");
    }

    var agent = await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.GetStatus });
    Console.WriteLine($"User Tray-Agent:  {(agent.Success ? $"LÄUFT (PID {agent.Status?.ProcessId}, Session {agent.Status?.SessionId})" : "NICHT GESTARTET")}");
    return 0;
}

static int CmdPurge(MultiAdSyncCoordinator coordinator)
{
    coordinator.PurgeAllSessionCredentials();
    Console.WriteLine("Alle verwalteten LSA-Extra-Credentials, Realm-Tickets & CredMan-Einträge wurden entfernt.");
    return 0;
}

static async Task<int> CmdTestSsoAsync(
    string[] args,
    DpapiVault vault,
    AdDiscoveryService discovery,
    LsaKerberosManager lsa,
    CredentialManagerSync credMan)
{
    if (args.Length == 0)
    {
        Console.Error.WriteLine("Verwendung: multiad test-sso <url|unc|fqdn|spn>");
        return 1;
    }

    var target = args[0];
    var host = RoutingMatcher.ExtractTargetHost(target);
    var match = RoutingMatcher.ResolveBestMatch(target, vault.GetAllProfiles());

    var joinInfo = MachineJoinInfo.Detect();
    Console.WriteLine("=== Multi-AD SSO Diagnose ===");
    Console.WriteLine($"System:        {joinInfo.DisplayLabel}");
    Console.WriteLine($"Ziel:          {target} (Host: {host})");

    if (match is null)
    {
        Console.WriteLine("1. Routing:    KEIN Fremd-AD-Match (Primäre Domain wird verwendet).");
        return 0;
    }

    var p = match.Profile;
    Console.WriteLine($"1. Routing:    OK -> {p.Upn} (Realm: {p.Realm}, Pattern: {match.MatchedPattern})");

    var disc = await discovery.DiscoverAsync(p.DnsDomain);
    Console.WriteLine($"2. DNS/KDC:    {(disc.IsAnyKdcReachable ? "OK" : "WARNUNG")} -> KDCs={disc.KdcEndpoints.Count}, Erreichbar={disc.IsAnyKdcReachable}");

    var svc = await IpcClient.SendServiceRequestAsync(new ServiceRequest { Command = ServiceCommand.GetStatus });
    var realmActive = svc.Status?.ManagedRealms.Contains(p.Realm, StringComparer.OrdinalIgnoreCase) == true;
    Console.WriteLine($"3. System-Pol: {(svc.Success && realmActive ? "OK" : "WARNUNG")} -> Service={(svc.Success ? "Läuft" : "Offline")}, Realm-Mapping={(realmActive ? "Aktiv" : "Fehlt")}");

    var tickets = lsa.QueryTicketCache();
    var matchingTickets = tickets.Where(t =>
        t.ClientRealm.Equals(p.Realm, StringComparison.OrdinalIgnoreCase) ||
        t.ServerRealm.Equals(p.Realm, StringComparison.OrdinalIgnoreCase)).ToList();
    Console.WriteLine($"4. LSA-Cache:  {matchingTickets.Count} Ticket(s) für Realm {p.Realm} vorhanden.");

    var credEntries = credMan.ListManagedCredentials()
        .Where(c => c.Comment.Contains(p.Id.ToString("N"), StringComparison.OrdinalIgnoreCase))
        .ToList();
    Console.WriteLine($"5. CredMan:    {credEntries.Count} Session-Eintrag/Einträge aktiv.");

    if (joinInfo.IsWorkgroup)
    {
        var hasZoneMap = svc.Status?.ManagedZoneMapDomains.Count > 0;
        var hasWinRm = svc.Status?.ManagedWinRmTrustedHosts.Count > 0;
        var hasNrpt = svc.Status?.ManagedNrptRules.Count > 0;
        Console.WriteLine($"6. Workgroup:  ZoneMap={(hasZoneMap ? "OK" : "Aus")}, WinRM-Trusted={(hasWinRm ? "OK" : "Aus")}, NRPT={(hasNrpt ? "OK" : "Nicht gesetzt")}");
        if (!disc.IsAnyKdcReachable && p.DnsServers.Count == 0 && p.KdcAddresses.Count == 0)
        {
            Console.WriteLine("   Hinweis:    Auf Workgroup-Systemen sollte bei internen ADs '--dns <AD-DNS-IP>' (NRPT) oder '--kdc <KDC-Host>' angegeben werden.");
        }
    }

    return 0;
}

static async Task<int> CmdLockscreenAsync(string[] args)
{
    var sub = args.Length > 0 ? args[0].ToLowerInvariant() : "status";
    const string credProvGuid = "{8F4B3B21-6E9A-4D7F-9B12-7A4C8E51A901}";

    switch (sub)
    {
        case "status":
        {
            using var hklm = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
            using var cpKey = hklm.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{credProvGuid}");
            using var lsKey = hklm.OpenSubKey(@"SOFTWARE\MultiAdAuth\Lockscreen");
            var domains = lsKey?.GetValue("Domains") as string[] ?? [];
            var enabled = (lsKey?.GetValue("Enabled") as int?) ?? 1;

            Console.WriteLine($"Lockscreen Credential Provider: {(cpKey is not null ? "REGISTRIERT" : "NICHT REGISTRIERT")}");
            Console.WriteLine($"Aktiviert (Registry):           {(enabled != 0 ? "Ja" : "Nein")}");
            Console.WriteLine($"Auswählbare AD-Domänen:         {(domains.Length == 0 ? "(keine - freie Eingabe aktiv)" : string.Join(", ", domains))}");
            return 0;
        }

        case "domains":
        {
            if (args.Length < 2)
            {
                Console.Error.WriteLine("Verwendung: multiad lockscreen domains <corp-b.local,corp-c.de>");
                return 1;
            }
            var domains = SplitCsv(args[1]);
            var resp = await IpcClient.SendServiceRequestAsync(new ServiceRequest
            {
                Command = ServiceCommand.SetLockscreenDomains,
                LockscreenDomains = domains
            });
            Console.WriteLine(resp.Message);
            return resp.Success ? 0 : 1;
        }

        case "install":
        {
            var opts = ParseOptions(args[1..]);
            var dllPath = opts.GetValueOrDefault("--dll")
                ?? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "MultiAdAuth.CredentialProvider", "bin", "x64", "Release", "MultiAdAuth.CredentialProvider.dll"));
            if (!File.Exists(dllPath))
            {
                Console.Error.WriteLine($"DLL nicht gefunden: {dllPath}");
                return 1;
            }

            var rc = RunProcess("regsvr32.exe", $"/s \"{dllPath}\"");
            if (rc != 0)
            {
                Console.Error.WriteLine($"regsvr32 fehlgeschlagen (ExitCode {rc}). Als Administrator ausführen.");
                return rc;
            }

            // Register MultiAdAuth.Agent in HKLM Run so every shadow/mapped logon receives SSO handoff automatically
            var agentExe = opts.GetValueOrDefault("--agent")
                ?? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "MultiAdAuth.Agent", "bin", "Debug", "net10.0-windows", "MultiAdAuth.Agent.exe"));
            if (File.Exists(agentExe))
            {
                using var hklm = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
                using var runKey = hklm.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true);
                runKey.SetValue("MultiAdAuthAgent", $"\"{agentExe}\"");
            }

            Console.WriteLine($"Lockscreen Credential Provider registriert ({dllPath}).");
            return 0;
        }

        case "uninstall":
        {
            var opts = ParseOptions(args[1..]);
            var dllPath = opts.GetValueOrDefault("--dll")
                ?? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "MultiAdAuth.CredentialProvider", "bin", "x64", "Release", "MultiAdAuth.CredentialProvider.dll"));
            if (File.Exists(dllPath))
            {
                RunProcess("regsvr32.exe", $"/u /s \"{dllPath}\"");
            }
            else
            {
                using var hklm = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
                hklm.DeleteSubKeyTree($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{credProvGuid}", throwOnMissingSubKey: false);
            }

            using (var hklm = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64))
            using (var runKey = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true))
            {
                runKey?.DeleteValue("MultiAdAuthAgent", throwOnMissingValue: false);
            }

            Console.WriteLine("Lockscreen Credential Provider entfernt.");
            return 0;
        }

        default:
            Console.Error.WriteLine("Verwendung: multiad lockscreen <status|domains|install|uninstall>");
            return 1;
    }
}

static int RunProcess(string fileName, string arguments)
{
    using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
    {
        FileName = fileName,
        Arguments = arguments,
        UseShellExecute = false
    });
    proc?.WaitForExit();
    return proc?.ExitCode ?? 1;
}

static void PrintSyncReport(SyncReport report)
{
    Console.WriteLine($"System-Service Policy Sync: {(report.ServicePolicySynced ? "OK" : "WARNUNG")} - {report.ServicePolicyMessage}");
    foreach (var p in report.Profiles)
    {
        Console.WriteLine($"  [{p.Upn} -> {p.Realm}]");
        Console.WriteLine($"    LSA Kerberos: {(p.LsaKerberosOk ? "OK" : "FEHLER")} - {p.LsaKerberosMessage}");
        Console.WriteLine($"    CredMan:      {(p.CredManOk ? "OK" : "FEHLER")} - {p.CredManMessage}");
    }
}

static Dictionary<string, string> ParseOptions(string[] args)
{
    var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    for (int i = 0; i < args.Length - 1; i++)
    {
        if (args[i].StartsWith("--", StringComparison.Ordinal) && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
        {
            dict[args[i]] = args[i + 1];
            i++;
        }
    }
    return dict;
}

static List<string> SplitCsv(string raw)
    => raw.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
          .Distinct(StringComparer.OrdinalIgnoreCase)
          .ToList();

static string ReadPasswordMasked()
{
    var sb = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
            break;
        if (key.Key == ConsoleKey.Backspace)
        {
            if (sb.Length > 0)
            {
                sb.Remove(sb.Length - 1, 1);
                Console.Write("\b \b");
            }
        }
        else if (!char.IsControl(key.KeyChar))
        {
            sb.Append(key.KeyChar);
            Console.Write('*');
        }
    }
    return sb.ToString();
}
