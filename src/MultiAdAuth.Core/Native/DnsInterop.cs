using System.Runtime.InteropServices;

namespace MultiAdAuth.Core.Native;

internal static class DnsInterop
{
    internal const ushort DnsTypeSrv = 33;
    internal const uint DnsQueryStandard = 0x00000000;
    internal const uint DnsQueryBypassCache = 0x00000008;
    internal const int DnsFreeRecordList = 1;

    [StructLayout(LayoutKind.Sequential)]
    internal struct DNS_RECORDW_HEADER
    {
        public IntPtr pNext;
        public IntPtr pName;
        public ushort wType;
        public ushort wDataLength;
        public uint Flags;
        public uint dwTtl;
        public uint dwReserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct DNS_SRV_DATAW
    {
        public IntPtr pNameTarget;
        public ushort wPriority;
        public ushort wWeight;
        public ushort wPort;
        public ushort Pad;
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, SetLastError = false)]
    internal static extern int DnsQuery(
        string pszName,
        ushort wType,
        uint options,
        IntPtr pExtra,
        out IntPtr ppQueryResults,
        IntPtr pReserved);

    [DllImport("dnsapi.dll", SetLastError = false)]
    internal static extern void DnsRecordListFree(IntPtr pRecordList, int freeType);

    [DllImport("dnsapi.dll", SetLastError = false)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool DnsFlushResolverCache();
}
