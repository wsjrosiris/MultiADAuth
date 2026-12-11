namespace MultiAdAuth.Core.Models;

/// <summary>
/// Represents a configured external (untrusted) Active Directory identity and its routing rules.
/// </summary>
public sealed class AdProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>
    /// Friendly display name shown in the Agent UI and CLI.
    /// </summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>
    /// User Principal Name (e.g. max.mustermann@corp-b.local) or DOMAIN\user.
    /// </summary>
    public string Upn { get; set; } = string.Empty;

    /// <summary>
    /// Kerberos Realm in uppercase (e.g. CORP-B.LOCAL).
    /// </summary>
    public string Realm { get; set; } = string.Empty;

    /// <summary>
    /// DNS domain name of the target AD (e.g. corp-b.local).
    /// </summary>
    public string DnsDomain { get; set; } = string.Empty;

    /// <summary>
    /// Optional NetBIOS domain name (e.g. CORPB) used for legacy NTLM fallback if needed.
    /// </summary>
    public string? NetBiosDomain { get; set; }

    /// <summary>
    /// Hostname/FQDN patterns routed to this AD (e.g. "*.corp-b.local", "corp-b.local", "app.partner.de").
    /// </summary>
    public List<string> HostPatterns { get; set; } = [];

    /// <summary>
    /// Optional explicit KDC hostnames or IPs (overrides or supplements DNS SRV).
    /// </summary>
    public List<string> KdcAddresses { get; set; } = [];

    /// <summary>
    /// Optional HTTPS KDC Proxy URL (e.g. https://kdcproxy.corp-b.local/KdcProxy).
    /// </summary>
    public string? KdcProxyUrl { get; set; }

    /// <summary>
    /// Optional DNS server IPs for NRPT split-DNS routing of this AD namespace.
    /// </summary>
    public List<string> DnsServers { get; set; } = [];

    /// <summary>
    /// Inject credentials into the current Windows LSA Kerberos logon session via KerbAddExtraCredentials.
    /// </summary>
    public bool EnableKerberosInjection { get; set; } = true;

    /// <summary>
    /// Synchronize session-scoped targets into Windows Credential Manager (for SMB, RDP, NTLM fallback).
    /// </summary>
    public bool EnableCredentialManagerSync { get; set; } = true;

    /// <summary>
    /// Add host patterns to Edge/Chrome AuthServerAllowlist policies via the privileged Windows Service.
    /// </summary>
    public bool EnableBrowserAllowlist { get; set; } = true;

    /// <summary>
    /// Configure Windows NRPT split-DNS rules when DnsServers are specified.
    /// </summary>
    public bool EnableNrpt { get; set; }

    /// <summary>
    /// Register AD domains in Windows Internet Settings ZoneMap (Intranet Zone) for WinINet/Office/Workgroup SSO.
    /// </summary>
    public bool EnableZoneMap { get; set; } = true;

    /// <summary>
    /// Add host patterns to WinRM Client TrustedHosts (required on workgroup/untrusted machines).
    /// </summary>
    public bool EnableWinRmTrustedHosts { get; set; } = true;

    /// <summary>
    /// Allow CredSSP fresh credential delegation for TERMSRV/&lt;pattern&gt; (for RDP on workgroup machines).
    /// </summary>
    public bool EnableCredSspDelegation { get; set; }

    public bool Enabled { get; set; } = true;

    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>
    /// Parses a UPN (user@domain.tld) or Down-Level Logon Name (DOMAIN\user) into (userName, domain).
    /// </summary>
    public static (string UserName, string Domain) ParseIdentity(string identity, string? fallbackDomain = null)
    {
        if (string.IsNullOrWhiteSpace(identity))
            throw new ArgumentException("Identity must not be empty.", nameof(identity));

        var trimmed = identity.Trim();
        var atCount = trimmed.Count(c => c == '@');
        var slashCount = trimmed.Count(c => c == '\\');

        if (atCount > 1 || slashCount > 1 || (atCount > 0 && slashCount > 0))
            throw new ArgumentException($"Identity '{identity}' has ambiguous UPN/domain separators.", nameof(identity));

        if (atCount == 1)
        {
            var atIndex = trimmed.IndexOf('@');
            if (atIndex <= 0 || atIndex >= trimmed.Length - 1)
                throw new ArgumentException($"Identity '{identity}' has an invalid UPN format.", nameof(identity));

            return (trimmed[..atIndex], trimmed[(atIndex + 1)..]);
        }

        if (slashCount == 1)
        {
            var slashIndex = trimmed.IndexOf('\\');
            if (slashIndex <= 0 || slashIndex >= trimmed.Length - 1)
                throw new ArgumentException($"Identity '{identity}' has an invalid DOMAIN\\user format.", nameof(identity));

            return (trimmed[(slashIndex + 1)..], trimmed[..slashIndex]);
        }

        if (!string.IsNullOrWhiteSpace(fallbackDomain))
        {
            return (trimmed, fallbackDomain.Trim());
        }

        throw new ArgumentException(
            $"Identity '{identity}' must be in UPN (user@domain) or DOMAIN\\user format.",
            nameof(identity));
    }

    public (string UserName, string Domain) GetKerberosCredentialIdentity()
    {
        // Prefer sAMAccountName/local-part + Realm/DnsDomain for KerbAddExtraCredentials,
        // or fallback to UPN parsing.
        var (user, domain) = ParseIdentity(Upn, DnsDomain);
        var effectiveDomain = !string.IsNullOrWhiteSpace(Realm)
            ? Realm.Trim().ToUpperInvariant()
            : domain.Trim().ToUpperInvariant();
        return (user, effectiveDomain);
    }

    public string GetCredentialManagerUserName()
    {
        var trimmed = Upn.Trim();
        if (trimmed.Contains('@') || trimmed.Contains('\\'))
            return trimmed;

        var dom = !string.IsNullOrWhiteSpace(NetBiosDomain) ? NetBiosDomain.Trim() : DnsDomain.Trim();
        return string.IsNullOrWhiteSpace(dom) ? trimmed : $"{dom}\\{trimmed}";
    }
}
