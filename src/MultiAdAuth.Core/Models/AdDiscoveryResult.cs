namespace MultiAdAuth.Core.Models;

public sealed record SrvEndpoint(
    string Host,
    ushort Port,
    ushort Priority,
    ushort Weight,
    bool IsReachable);

public sealed class AdDiscoveryResult
{
    public string QueryInput { get; init; } = string.Empty;
    public string CandidateDomain { get; init; } = string.Empty;
    public string Realm { get; init; } = string.Empty;
    public List<SrvEndpoint> KdcEndpoints { get; init; } = [];
    public List<SrvEndpoint> LdapEndpoints { get; init; } = [];
    public List<string> SuggestedHostPatterns { get; init; } = [];
    public bool IsAnyKdcReachable => KdcEndpoints.Any(e => e.IsReachable);
    public bool Success => KdcEndpoints.Count > 0 || LdapEndpoints.Count > 0;
    public List<string> Diagnostics { get; init; } = [];
}

public sealed class KerberosTicketInfo
{
    public string ClientName { get; init; } = string.Empty;
    public string ClientRealm { get; init; } = string.Empty;
    public string ServerName { get; init; } = string.Empty;
    public string ServerRealm { get; init; } = string.Empty;
    public DateTimeOffset StartTimeUtc { get; init; }
    public DateTimeOffset EndTimeUtc { get; init; }
    public DateTimeOffset RenewTimeUtc { get; init; }
    public int EncryptionType { get; init; }
    public uint TicketFlags { get; init; }
    public string KdcCalled { get; init; } = string.Empty;

    public bool IsTgt => ServerName.StartsWith("krbtgt/", StringComparison.OrdinalIgnoreCase);
    public bool IsExpired => EndTimeUtc <= DateTimeOffset.UtcNow;
}

public sealed class ProfileSyncResult
{
    public Guid ProfileId { get; init; }
    public string Upn { get; init; } = string.Empty;
    public string Realm { get; init; } = string.Empty;
    public bool LsaKerberosOk { get; set; }
    public string? LsaKerberosMessage { get; set; }
    public bool CredManOk { get; set; }
    public int CredManEntriesWritten { get; set; }
    public string? CredManMessage { get; set; }
    public bool OverallSuccess => LsaKerberosOk && CredManOk;
}

public sealed class SyncReport
{
    public DateTimeOffset SyncedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool ServicePolicySynced { get; set; }
    public string? ServicePolicyMessage { get; set; }
    public List<ProfileSyncResult> Profiles { get; init; } = [];
}
