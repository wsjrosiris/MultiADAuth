using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Agent;

public sealed class AgentPreviewData
{
    public string UserName { get; init; } = @"CONTOSO\max.mustermann";
    public string MachineLabel { get; init; } = "Domain-Joined (corp-a.local)";
    public bool IsWorkgroup { get; init; }
    public List<AdProfile> Profiles { get; init; } = [];
    public SyncReport? Report { get; init; }
    public List<KerberosTicketInfo> Tickets { get; init; } = [];
    public bool LockscreenInstalled { get; init; } = true;
}
