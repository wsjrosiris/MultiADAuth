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

    public string DisplayLabel => GetDisplayLabel(AppLanguage.Current);

    public string GetDisplayLabel(AppLanguageKind language)
    {
        var de = language == AppLanguageKind.German;
        return Kind switch
        {
            MachineJoinKind.Domain => de ? $"AD-Domäne ({Name})" : $"AD Domain ({Name})",
            MachineJoinKind.Workgroup => de ? $"Workgroup / Nicht in Domäne ({Name})" : $"Workgroup / Non-domain ({Name})",
            MachineJoinKind.Unjoined => de ? "Nicht gejoint (Standalone)" : "Unjoined (Standalone)",
            _ => de ? "Unbekannt" : "Unknown"
        };
    }

    public static MachineJoinInfo Detect()
    {
        IntPtr namePtr = IntPtr.Zero;
        var status = NetGetJoinInformation(null, out namePtr, out var joinStatus);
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
            if (status == 0 && namePtr != IntPtr.Zero)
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
