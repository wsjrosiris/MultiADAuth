using System.Text.Json.Serialization;

namespace MultiAdAuth.Core.Models;

public static class IpcConstants
{
    public const string ServicePipeName = "MultiAdAuth.Service.Pipe";
    public const string AgentPipePrefix = "MultiAdAuth.Agent.Pipe.";

    public static string GetCurrentSessionAgentPipeName()
        => $"{AgentPipePrefix}{GetSessionId()}";

    public static string GetAgentPipeNameForSession(int sessionId)
        => $"{AgentPipePrefix}{sessionId}";

    private static int GetSessionId()
    {
        using var proc = System.Diagnostics.Process.GetCurrentProcess();
        return proc.SessionId;
    }
}

public sealed class RealmSystemConfig
{
    public Guid ProfileId { get; set; }
    public string Realm { get; set; } = string.Empty;
    public string DnsDomain { get; set; } = string.Empty;
    public List<string> HostPatterns { get; set; } = [];
    public List<string> KdcAddresses { get; set; } = [];
    public string? KdcProxyUrl { get; set; }
    public List<string> DnsServers { get; set; } = [];
    public bool EnableBrowserAllowlist { get; set; } = true;
    public bool EnableNrpt { get; set; }
    public bool EnableZoneMap { get; set; } = true;
    public bool EnableWinRmTrustedHosts { get; set; } = true;
    public bool EnableCredSspDelegation { get; set; }
    public bool Enabled { get; set; } = true;
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ServiceCommand
{
    Ping,
    GetStatus,
    SyncAll,
    RemoveRealm,
    ClearAllManaged,
    AuthenticateForLogon,
    ClaimLogonHandoff,
    SetLockscreenDomains
}

public sealed class LockscreenAuthRequest
{
    public string Domain { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public bool IsUnlock { get; set; }
}

public sealed class LockscreenAuthResult
{
    public string LocalDomain { get; set; } = ".";
    public string LocalUsername { get; set; } = string.Empty;
    public string LocalPassword { get; set; } = string.Empty;
    public string LocalUserSid { get; set; } = string.Empty;
    public string VerifiedUpn { get; set; } = string.Empty;
    public string VerifiedRealm { get; set; } = string.Empty;
}

public sealed class LogonHandoffPayload
{
    public AdProfile Profile { get; set; } = new();
    public string AdPassword { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAtUtc { get; set; }
}

public sealed class ServiceRequest
{
    public ServiceCommand Command { get; set; }
    public List<RealmSystemConfig> Realms { get; set; } = [];
    public string? RealmToRemove { get; set; }
    public LockscreenAuthRequest? LockscreenAuth { get; set; }
    public List<string>? LockscreenDomains { get; set; }
}

public sealed class ServiceStatusInfo
{
    public string ServiceVersion { get; set; } = "1.0.0";
    public bool IsElevated { get; set; }
    public List<string> ManagedRealms { get; set; } = [];
    public List<string> ManagedHostMappings { get; set; } = [];
    public List<string> ManagedBrowserAllowlistEntries { get; set; } = [];
    public List<string> ManagedNrptRules { get; set; } = [];
    public List<string> ManagedZoneMapDomains { get; set; } = [];
    public List<string> ManagedWinRmTrustedHosts { get; set; } = [];
    public DateTimeOffset? LastSyncedAtUtc { get; set; }
}

public sealed class ServiceResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public string? ErrorDetail { get; set; }
    public ServiceStatusInfo? Status { get; set; }
    public LockscreenAuthResult? LockscreenAuthResult { get; set; }
    public LogonHandoffPayload? HandoffPayload { get; set; }
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AgentCommand
{
    Ping,
    GetStatus,
    TriggerSync,
    PurgeSessionCredentials
}

public sealed class AgentRequest
{
    public AgentCommand Command { get; set; }
}

public sealed class AgentStatusSnapshot
{
    public int ProcessId { get; set; }
    public int SessionId { get; set; }
    public string CurrentWindowsUser { get; set; } = string.Empty;
    public int ConfiguredProfileCount { get; set; }
    public SyncReport? LastSyncReport { get; set; }
}

public sealed class AgentResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public AgentStatusSnapshot? Status { get; set; }
}
