using System.Text;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

try
{
    var (filteredArgs, langError) = ExtractLanguageFlag(args);
    if (langError is not null)
    {
        Console.Error.WriteLine(langError);
        return 1;
    }

    if (filteredArgs.Length == 0 || filteredArgs[0] is "-h" or "--help" or "help")
    {
        PrintHelp();
        return 0;
    }

    var command = filteredArgs[0].ToLowerInvariant();
    var rest = filteredArgs[1..];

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
        "purge" => await CmdPurgeAsync(coordinator),
        "test-sso" => await CmdTestSsoAsync(rest, vault, discovery, lsa, credMan),
        "lockscreen" => await CmdLockscreenAsync(rest),
        _ => UnknownCommand(command)
    };
}
catch (UnauthorizedAccessException ex)
{
    Console.Error.WriteLine(AppLanguage.L(
        $"Zugriff verweigert (Administratorrechte erforderlich?): {ex.Message}",
        $"Access denied (run as Administrator?): {ex.Message}"));
    return 1;
}
catch (Exception ex) when (ex is ArgumentException or IOException or System.Text.Json.JsonException or TimeoutException)
{
    Console.Error.WriteLine($"{AppLanguage.L("Fehler", "Error")}: {ex.Message}");
    return 1;
}

static (string[] Args, string? Error) ExtractLanguageFlag(string[] inputArgs)
{
    var output = new List<string>(inputArgs.Length);
    for (int i = 0; i < inputArgs.Length; i++)
    {
        if (inputArgs[i].Equals("--lang", StringComparison.OrdinalIgnoreCase))
        {
            if (i + 1 >= inputArgs.Length)
                return ([], "Missing value for '--lang'. Expected 'de' or 'en'.");

            if (!AppLanguage.TryParse(inputArgs[i + 1], out var kind))
                return ([], $"Unsupported '--lang' value '{inputArgs[i + 1]}'. Expected 'de' or 'en'.");

            AppLanguage.SetSessionOverride(kind);
            i++;
            continue;
        }
        output.Add(inputArgs[i]);
    }
    return ([.. output], null);
}

static void PrintHelp()
{
    Console.WriteLine(AppLanguage.L("""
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
          --lang <de|en>            Ausgabesprache erzwingen
        """, """
        Multi-AD Authentication CLI (multiad)
        =====================================
        Usage:
          multiad discover <upn-or-fqdn>         Discover AD realm & KDCs via DNS SRV
          multiad resolve <url|unc|fqdn|spn>     Show which AD profile matches a target
          multiad add --upn <user@domain> [...]  Add AD account (DPAPI) & synchronize
          multiad list                           List configured AD profiles
          multiad remove <upn-or-realm>        Remove profile, tickets & routing
          multiad sync                           Synchronize Service, LSA & CredMan
          multiad tickets                        Show Kerberos ticket cache (klist)
          multiad status                         Show Windows Service & Agent status
          multiad purge                          Purge active session tickets/creds
          multiad test-sso <target>              End-to-end diagnostics for URL/UNC/FQDN
          multiad lockscreen <status|domains|install|uninstall>
                                                 Manage Windows Lockscreen sign-in

        Options for 'add':
          --upn <user@domain>       UPN or DOMAIN\user (required)
          --name <display-name>     Optional display name
          --realm <REALM>           Explicit Kerberos realm (auto-discovered by default)
          --domain <dns-domain>     Explicit DNS domain
          --patterns <p1,p2>        Host patterns (default: *.<domain>,<domain>)
          --kdc <host1,host2>       Explicit KDC servers
          --kdc-proxy <https-url>   HTTPS KDC Proxy URL
          --dns <ip1,ip2>           DNS servers for NRPT Split-DNS
          --nrpt                    Enable NRPT Split-DNS rules
          --no-kerb                 Disable LSA Kerberos injection
          --no-credman              Disable Credential Manager sync
          --no-browser              Disable Edge/Chrome allowlist
          --no-zonemap              Disable Internet Intranet ZoneMap
          --no-winrm                Disable WinRM TrustedHosts
          --credssp                 Enable RDP CredSSP delegation (TERMSRV/*)
          --password-stdin          Read password from stdin (for automation)
          --lang <de|en>            Override output language
        """));
}

static int UnknownCommand(string cmd)
{
    Console.Error.WriteLine(AppLanguage.L(
        $"Unbekannter Befehl: '{cmd}'. Nutze 'multiad --help'.",
        $"Unknown command: '{cmd}'. Use 'multiad --help'."));
    return 1;
}

static async Task<int> CmdDiscoverAsync(string[] args, AdDiscoveryService discovery)
{
    if (args.Length == 0)
    {
        Console.Error.WriteLine(AppLanguage.L("Verwendung: multiad discover <upn-oder-fqdn>", "Usage: multiad discover <upn-or-fqdn>"));
        return 1;
    }

    var res = await discovery.DiscoverAsync(args[0]);
    Console.WriteLine($"{AppLanguage.L("Eingabe:", "Input:")}           {res.QueryInput}");
    Console.WriteLine($"{AppLanguage.L("Ermittelte Domäne:", "Detected Domain:")} {res.CandidateDomain}");
    Console.WriteLine($"Kerberos Realm:   {res.Realm}");
    Console.WriteLine($"Patterns:         {string.Join(", ", res.SuggestedHostPatterns)}");

    Console.WriteLine("KDC Endpoints:");
    if (res.KdcEndpoints.Count == 0)
        Console.WriteLine(AppLanguage.L("  (keine DNS SRV-Einträge gefunden)", "  (no DNS SRV records found)"));
    else
        foreach (var k in res.KdcEndpoints)
            Console.WriteLine($"  - {k.Host}:{k.Port} (Prio {k.Priority}, Weight {k.Weight}) -> {(k.IsReachable ? AppLanguage.L("ERREICHBAR", "REACHABLE") : AppLanguage.L("NICHT ERREICHBAR", "UNREACHABLE"))}");

    Console.WriteLine("LDAP Endpoints:");
    if (res.LdapEndpoints.Count == 0)
        Console.WriteLine(AppLanguage.L("  (keine DNS SRV-Einträge gefunden)", "  (no DNS SRV records found)"));
    else
        foreach (var l in res.LdapEndpoints)
            Console.WriteLine($"  - {l.Host}:{l.Port} -> {(l.IsReachable ? AppLanguage.L("ERREICHBAR", "REACHABLE") : AppLanguage.L("NICHT ERREICHBAR", "UNREACHABLE"))}");

    foreach (var d in res.Diagnostics)
        Console.WriteLine($"Info: {d}");

    return res.Success ? 0 : 2;
}

static int CmdResolve(string[] args, DpapiVault vault)
{
    if (args.Length == 0)
    {
        Console.Error.WriteLine(AppLanguage.L("Verwendung: multiad resolve <url|unc|fqdn|spn>", "Usage: multiad resolve <url|unc|fqdn|spn>"));
        return 1;
    }

    var target = args[0];
    var host = RoutingMatcher.ExtractTargetHost(target);
    var match = RoutingMatcher.ResolveBestMatch(target, vault.GetAllProfiles());

    Console.WriteLine($"{AppLanguage.L("Ziel-Eingabe:", "Target Input:")}  {target}");
    Console.WriteLine($"{AppLanguage.L("Extrah. Host:", "Parsed Host:")}   {host}");
    if (match is null)
    {
        Console.WriteLine(AppLanguage.L(
            "Ergebnis:      Kein Fremd-AD-Match → Windows nutzt primäre Domain.",
            "Result:        No external AD match → Windows uses primary domain."));
        return 0;
    }

    Console.WriteLine($"{AppLanguage.L("Treffer-AD:", "Matched AD:")}    {match.Profile.DisplayName} ({match.Profile.Realm})");
    Console.WriteLine($"{AppLanguage.L("Identität:", "Identity:")}      {match.Profile.Upn}");
    Console.WriteLine($"Pattern:       {match.MatchedPattern} (Score {match.SpecificityScore})");
    return 0;
}

static async Task<int> CmdAddAsync(
    string[] args,
    DpapiVault vault,
    AdDiscoveryService discovery,
    MultiAdSyncCoordinator coordinator)
{
    var (opts, flags, parseErr) = ParseOptionsStrict(
        args,
        valueOptions: ["--upn", "--name", "--realm", "--domain", "--patterns", "--kdc", "--kdc-proxy", "--dns"],
        switchOptions: ["--password-stdin", "--no-kerb", "--no-credman", "--no-browser", "--no-zonemap", "--no-winrm", "--credssp", "--nrpt"]);
    if (parseErr is not null)
    {
        Console.Error.WriteLine(parseErr);
        return 1;
    }

    if (!opts.TryGetValue("--upn", out var upn) || string.IsNullOrWhiteSpace(upn))
    {
        Console.Error.WriteLine(AppLanguage.L("Fehler: --upn <user@domain> ist erforderlich.", "Error: --upn <user@domain> is required."));
        return 1;
    }

    string parsedDomain;
    try
    {
        (_, parsedDomain) = AdProfile.ParseIdentity(upn, opts.GetValueOrDefault("--domain"));
    }
    catch (ArgumentException ex)
    {
        Console.Error.WriteLine($"{AppLanguage.L("Fehler", "Error")}: {ex.Message}");
        return 1;
    }

    var disc = await discovery.DiscoverAsync(opts.GetValueOrDefault("--domain") ?? upn);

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
    if (flags.Contains("--password-stdin"))
    {
        password = (await Console.In.ReadLineAsync()) ?? string.Empty;
    }
    else
    {
        Console.Write(AppLanguage.L($"Passwort für {upn}: ", $"Password for {upn}: "));
        password = ReadPasswordMasked();
        Console.WriteLine();
    }

    if (string.IsNullOrEmpty(password))
    {
        Console.Error.WriteLine(AppLanguage.L("Fehler: Passwort darf nicht leer sein.", "Error: Password cannot be empty."));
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
        EnableKerberosInjection = !flags.Contains("--no-kerb"),
        EnableCredentialManagerSync = !flags.Contains("--no-credman"),
        EnableBrowserAllowlist = !flags.Contains("--no-browser"),
        EnableZoneMap = !flags.Contains("--no-zonemap"),
        EnableWinRmTrustedHosts = !flags.Contains("--no-winrm"),
        EnableCredSspDelegation = flags.Contains("--credssp"),
        EnableNrpt = flags.Contains("--nrpt") || dnsServers.Count > 0
    };

    vault.SaveProfile(profile, password);
    Console.WriteLine(AppLanguage.L(
        $"Profil '{profile.Upn}' (Realm {profile.Realm}) im DPAPI-Vault gespeichert.",
        $"Saved profile '{profile.Upn}' (Realm {profile.Realm}) to DPAPI vault."));

    var report = await coordinator.SyncAllAsync();
    PrintSyncReport(report);
    await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.TriggerSync });
    return IsReportHealthy(report) ? 0 : 1;
}

static int CmdList(DpapiVault vault)
{
    var profiles = vault.GetAllProfiles();
    if (profiles.Count == 0)
    {
        Console.WriteLine(AppLanguage.L("Keine fremden AD-Profile konfiguriert.", "No external AD profiles configured."));
        return 0;
    }

    foreach (var p in profiles)
    {
        var state = p.Enabled ? AppLanguage.L("AKTIV", "ACTIVE") : AppLanguage.L("AUS", "OFF");
        Console.WriteLine($"- [{state}] {p.DisplayName}");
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
        Console.Error.WriteLine(AppLanguage.L("Verwendung: multiad remove <upn-oder-realm>", "Usage: multiad remove <upn-or-realm>"));
        return 1;
    }

    var profile = vault.FindProfileByUpnOrRealm(args[0]);
    if (profile is null)
    {
        Console.Error.WriteLine(AppLanguage.L($"Kein Profil für '{args[0]}' gefunden.", $"No profile found for '{args[0]}'."));
        return 1;
    }

    var (removed, msg) = await coordinator.RemoveProfileCompletelyAsync(profile.Id);
    Console.WriteLine(msg);
    await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.TriggerSync });
    return removed ? 0 : 1;
}

static async Task<int> CmdSyncAsync(MultiAdSyncCoordinator coordinator)
{
    var report = await coordinator.SyncAllAsync();
    PrintSyncReport(report);
    await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.TriggerSync });
    return IsReportHealthy(report) ? 0 : 1;
}

static int CmdTickets(LsaKerberosManager lsa)
{
    var tickets = lsa.QueryTicketCache();
    if (tickets.Count == 0)
    {
        Console.WriteLine(AppLanguage.L("Keine Kerberos-Tickets im aktuellen Session-Cache.", "No Kerberos tickets in current session cache."));
        return 0;
    }

    Console.WriteLine(AppLanguage.L($"Aktuelle LSA Kerberos-Tickets ({tickets.Count}):", $"Current LSA Kerberos tickets ({tickets.Count}):"));
    foreach (var t in tickets.OrderByDescending(x => x.IsTgt).ThenBy(x => x.ServerRealm))
    {
        Console.WriteLine($"  Client: {t.ClientName}@{t.ClientRealm}");
        Console.WriteLine($"  Server: {t.ServerName}@{t.ServerRealm}");
        Console.WriteLine($"  {AppLanguage.L("Gültig:", "Valid: ")} {t.StartTimeUtc.LocalDateTime:yyyy-MM-dd HH:mm} -> {t.EndTimeUtc.LocalDateTime:yyyy-MM-dd HH:mm} {(t.IsExpired ? AppLanguage.L("[ABGELAUFEN]", "[EXPIRED]") : "")}");
        if (!string.IsNullOrWhiteSpace(t.KdcCalled))
            Console.WriteLine($"  KDC:    {t.KdcCalled}");
        Console.WriteLine();
    }
    return 0;
}

static async Task<int> CmdStatusAsync(DpapiVault vault)
{
    var joinInfo = MachineJoinInfo.Detect();
    Console.WriteLine($"{AppLanguage.L("Computer-Status:", "Machine Status:")}  {joinInfo.DisplayLabel}");
    Console.WriteLine($"{AppLanguage.L("Vault-Datei:", "Vault File:")}      {vault.VaultFilePath}");
    Console.WriteLine($"{AppLanguage.L("Profile:", "Profiles:")}          {vault.GetAllProfiles().Count}");

    var svc = await IpcClient.SendServiceRequestAsync(new ServiceRequest { Command = ServiceCommand.GetStatus });
    Console.WriteLine($"{AppLanguage.L("Windows-Service:", "Windows Service:")}  {(svc.Success ? AppLanguage.L("LÄUFT", "RUNNING") : AppLanguage.L("NICHT ERREICHBAR", "UNREACHABLE"))} ({svc.Message})");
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
    Console.WriteLine($"{AppLanguage.L("User Tray-Agent:", "User Tray Agent:")}  {(agent.Success ? AppLanguage.L($"LÄUFT (PID {agent.Status?.ProcessId}, Session {agent.Status?.SessionId})", $"RUNNING (PID {agent.Status?.ProcessId}, Session {agent.Status?.SessionId})") : AppLanguage.L("NICHT GESTARTET", "NOT RUNNING"))}");
    return 0;
}

static async Task<int> CmdPurgeAsync(MultiAdSyncCoordinator coordinator)
{
    coordinator.PurgeAllSessionCredentials();
    await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.PurgeSessionCredentials });
    Console.WriteLine(AppLanguage.L(
        "Alle verwalteten LSA-Extra-Credentials, Realm-Tickets & CredMan-Einträge wurden entfernt.",
        "All managed LSA extra credentials, realm tickets & CredMan entries were purged."));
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
        Console.Error.WriteLine(AppLanguage.L("Verwendung: multiad test-sso <url|unc|fqdn|spn>", "Usage: multiad test-sso <url|unc|fqdn|spn>"));
        return 1;
    }

    var target = args[0];
    var host = RoutingMatcher.ExtractTargetHost(target);
    var match = RoutingMatcher.ResolveBestMatch(target, vault.GetAllProfiles());
    var joinInfo = MachineJoinInfo.Detect();

    Console.WriteLine(AppLanguage.L("=== Multi-AD SSO Diagnose ===", "=== Multi-AD SSO Diagnostics ==="));
    Console.WriteLine($"System:        {joinInfo.DisplayLabel}");
    Console.WriteLine($"{AppLanguage.L("Ziel:", "Target:")}          {target} (Host: {host})");

    if (match is null)
    {
        Console.WriteLine(AppLanguage.L(
            "1. Routing:    KEIN Fremd-AD-Match (Primäre Domain wird verwendet).",
            "1. Routing:    NO external AD match (primary domain will be used)."));
        return 0;
    }

    var p = match.Profile;
    Console.WriteLine($"1. Routing:    OK -> {p.Upn} (Realm: {p.Realm}, Pattern: {match.MatchedPattern})");

    var disc = await discovery.DiscoverAsync(p.DnsDomain);
    Console.WriteLine($"2. DNS/KDC:    {(disc.IsAnyKdcReachable ? "OK" : AppLanguage.L("WARNUNG", "WARNING"))} -> KDCs={disc.KdcEndpoints.Count}, {AppLanguage.L("Erreichbar", "Reachable")}={disc.IsAnyKdcReachable}");

    var svc = await IpcClient.SendServiceRequestAsync(new ServiceRequest { Command = ServiceCommand.GetStatus });
    var realmActive = svc.Status?.ManagedRealms.Contains(p.Realm, StringComparer.OrdinalIgnoreCase) == true;
    Console.WriteLine($"3. System-Pol: {(svc.Success && realmActive ? "OK" : AppLanguage.L("WARNUNG", "WARNING"))} -> Service={(svc.Success ? AppLanguage.L("Läuft", "Running") : "Offline")}, Realm-Mapping={(realmActive ? AppLanguage.L("Aktiv", "Active") : AppLanguage.L("Fehlt", "Missing"))}");

    var tickets = lsa.QueryTicketCache();
    var matchingTickets = tickets.Where(t =>
        t.ClientRealm.Equals(p.Realm, StringComparison.OrdinalIgnoreCase) ||
        t.ServerRealm.Equals(p.Realm, StringComparison.OrdinalIgnoreCase)).ToList();
    Console.WriteLine($"4. LSA-Cache:  {AppLanguage.L($"{matchingTickets.Count} Ticket(s) für Realm {p.Realm} vorhanden.", $"{matchingTickets.Count} ticket(s) present for realm {p.Realm}.")}");

    var credEntries = credMan.ListManagedCredentials()
        .Where(c => c.Comment.Contains(p.Id.ToString("N"), StringComparison.OrdinalIgnoreCase))
        .ToList();
    Console.WriteLine($"5. CredMan:    {AppLanguage.L($"{credEntries.Count} Session-Eintrag/Einträge aktiv.", $"{credEntries.Count} session entry/entries active.")}");

    if (joinInfo.IsWorkgroup)
    {
        var hasZoneMap = svc.Status?.ManagedZoneMapDomains.Count > 0;
        var hasWinRm = svc.Status?.ManagedWinRmTrustedHosts.Count > 0;
        var hasNrpt = svc.Status?.ManagedNrptRules.Count > 0;
        Console.WriteLine($"6. Workgroup:  ZoneMap={(hasZoneMap ? "OK" : AppLanguage.L("Aus", "Off"))}, WinRM-Trusted={(hasWinRm ? "OK" : AppLanguage.L("Aus", "Off"))}, NRPT={(hasNrpt ? "OK" : AppLanguage.L("Nicht gesetzt", "Not set"))}");
        if (!disc.IsAnyKdcReachable && p.DnsServers.Count == 0 && p.KdcAddresses.Count == 0)
        {
            Console.WriteLine(AppLanguage.L(
                "   Hinweis:    Auf Workgroup-Systemen sollte bei internen ADs '--dns <AD-DNS-IP>' (NRPT) oder '--kdc <KDC-Host>' angegeben werden.",
                "   Tip:        On workgroup systems with private ADs, specify '--dns <AD-DNS-IP>' (NRPT) or '--kdc <KDC-Host>'."));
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

            Console.WriteLine($"Lockscreen Credential Provider: {(cpKey is not null ? AppLanguage.L("REGISTRIERT", "REGISTERED") : AppLanguage.L("NICHT REGISTRIERT", "NOT REGISTERED"))}");
            Console.WriteLine($"{AppLanguage.L("Aktiviert (Registry):", "Enabled (Registry):")}           {(enabled != 0 ? AppLanguage.L("Ja", "Yes") : AppLanguage.L("Nein", "No"))}");
            Console.WriteLine($"{AppLanguage.L("Auswählbare AD-Domänen:", "Selectable AD Domains:")}         {(domains.Length == 0 ? AppLanguage.L("(keine - freie Eingabe aktiv)", "(none - manual input active)") : string.Join(", ", domains))}");
            return 0;
        }

        case "domains":
        {
            if (args.Length < 2)
            {
                Console.Error.WriteLine(AppLanguage.L("Verwendung: multiad lockscreen domains <corp-b.local,corp-c.de>", "Usage: multiad lockscreen domains <corp-b.local,corp-c.de>"));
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
            var (opts, _, parseErr) = ParseOptionsStrict(args[1..], ["--dll", "--agent"], []);
            if (parseErr is not null)
            {
                Console.Error.WriteLine(parseErr);
                return 1;
            }

            var dllPath = opts.GetValueOrDefault("--dll")
                ?? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "MultiAdAuth.CredentialProvider", "bin", "x64", "Release", "MultiAdAuth.CredentialProvider.dll"));
            if (!File.Exists(dllPath))
            {
                Console.Error.WriteLine(AppLanguage.L($"DLL nicht gefunden: {dllPath}", $"DLL not found: {dllPath}"));
                return 1;
            }

            var rc = RunProcess("regsvr32.exe", $"/s \"{dllPath}\"");
            if (rc != 0)
            {
                Console.Error.WriteLine(AppLanguage.L($"regsvr32 fehlgeschlagen (ExitCode {rc}). Als Administrator ausführen.", $"regsvr32 failed (ExitCode {rc}). Run as Administrator."));
                return rc;
            }

            var agentExe = opts.GetValueOrDefault("--agent")
                ?? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "MultiAdAuth.Agent", "bin", "Release", "net10.0-windows", "MultiAdAuth.Agent.exe"));
            if (!File.Exists(agentExe))
            {
                var debugAgent = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "MultiAdAuth.Agent", "bin", "Debug", "net10.0-windows", "MultiAdAuth.Agent.exe"));
                if (File.Exists(debugAgent))
                    agentExe = debugAgent;
            }
            if (File.Exists(agentExe))
            {
                using var hklm = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
                using var runKey = hklm.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true);
                runKey?.SetValue("MultiAdAuthAgent", $"\"{agentExe}\"");
            }

            Console.WriteLine(AppLanguage.L(
                $"Lockscreen Credential Provider registriert ({dllPath}).",
                $"Lockscreen Credential Provider registered ({dllPath})."));
            return 0;
        }

        case "uninstall":
        {
            var (opts, _, parseErr) = ParseOptionsStrict(args[1..], ["--dll"], []);
            if (parseErr is not null)
            {
                Console.Error.WriteLine(parseErr);
                return 1;
            }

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

            Console.WriteLine(AppLanguage.L("Lockscreen Credential Provider entfernt.", "Lockscreen Credential Provider removed."));
            return 0;
        }

        default:
            Console.Error.WriteLine(AppLanguage.L("Verwendung: multiad lockscreen <status|domains|install|uninstall>", "Usage: multiad lockscreen <status|domains|install|uninstall>"));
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
    Console.WriteLine($"{AppLanguage.L("System-Service Policy Sync:", "System Service Policy Sync:")} {(report.ServicePolicySynced ? "OK" : AppLanguage.L("WARNUNG", "WARNING"))} - {report.ServicePolicyMessage}");
    foreach (var p in report.Profiles)
    {
        Console.WriteLine($"  [{p.Upn} -> {p.Realm}]");
        Console.WriteLine($"    LSA Kerberos: {(p.LsaKerberosOk ? "OK" : AppLanguage.L("FEHLER", "ERROR"))} - {p.LsaKerberosMessage}");
        Console.WriteLine($"    CredMan:      {(p.CredManOk ? "OK" : AppLanguage.L("FEHLER", "ERROR"))} - {p.CredManMessage}");
    }
}

static bool IsReportHealthy(SyncReport report)
    => report.ServicePolicySynced && report.Profiles.All(p => p.OverallSuccess);

static (Dictionary<string, string> Values, HashSet<string> Switches, string? Error) ParseOptionsStrict(
    string[] args,
    IEnumerable<string> valueOptions,
    IEnumerable<string> switchOptions)
{
    var valSet = new HashSet<string>(valueOptions, StringComparer.OrdinalIgnoreCase);
    var swSet = new HashSet<string>(switchOptions, StringComparer.OrdinalIgnoreCase);
    var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    var switches = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    for (int i = 0; i < args.Length; i++)
    {
        var token = args[i];
        if (!token.StartsWith("--", StringComparison.Ordinal))
            return (values, switches, $"Unexpected positional argument '{token}'.");

        if (swSet.Contains(token))
        {
            switches.Add(token);
            continue;
        }

        if (valSet.Contains(token))
        {
            if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                return (values, switches, $"Missing value for option '{token}'.");

            values[token] = args[++i];
            continue;
        }

        return (values, switches, $"Unknown option '{token}'.");
    }

    return (values, switches, null);
}

static List<string> SplitCsv(string raw)
    => raw.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
          .Distinct(StringComparer.OrdinalIgnoreCase)
          .ToList();

static string ReadPasswordMasked()
{
    if (Console.IsInputRedirected)
        return Console.In.ReadLine() ?? string.Empty;

    var sb = new StringBuilder();
    try
    {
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
    finally
    {
        sb.Clear();
    }
}
