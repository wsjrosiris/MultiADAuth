using System.Runtime.InteropServices;

namespace MultiAdAuth.Core.Services;

public enum MachineJoinKind
{
    Unknown = 0,
    Unjoined = 1,
    Workgroup = 2,
    Domain = 3
}

public sealed record MachineJoinInfo(MachineJoinKind Kind, string Name)
{
    public bool IsDomainJoined => Kind == MachineJoinKind.Domain;
    public bool IsWorkgroup => Kind is MachineJoinKind.Workgroup or MachineJoinKind.Unjoined;

    public string DisplayLabel => Kind switch
    {
        MachineJoinKind.Domain => $"AD-Domäne ({Name})",
        MachineJoinKind.Workgroup => $"Workgroup / Nicht in Domäne ({Name})",
        MachineJoinKind.Unjoined => "Nicht gejoint (Standalone)",
        _ => "Unbekannt"
    };

    public static MachineJoinInfo Detect()
    {
        var status = NetGetJoinInformation(null, out var namePtr, out var joinStatus);
        try
        {
            if (status != 0)
                return new MachineJoinInfo(MachineJoinKind.Unknown, string.Empty);

            var name = namePtr != IntPtr.Zero ? Marshal.PtrToStringUni(namePtr) ?? string.Empty : string.Empty;
            var kind = joinStatus switch
            {
                1 => MachineJoinKind.Unjoined,
                2 => MachineJoinKind.Workgroup,
                3 => MachineJoinKind.Domain,
                _ => MachineJoinKind.Unknown
            };
            return new MachineJoinInfo(kind, name);
        }
        finally
        {
            if (namePtr != IntPtr.Zero)
                NetApiBufferFree(namePtr);
        }
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetGetJoinInformation(
        string? lpServer,
        out IntPtr lpNameBuffer,
        out int bufferType);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);
}
