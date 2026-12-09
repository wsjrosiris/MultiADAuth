using System.Runtime.InteropServices;

namespace MultiAdAuth.Core.Native;

internal static class LsaKerberosInterop
{
    internal const string KerberosPackageName = "Kerberos";

    internal const int KerbQueryTicketCacheMessage = 1;
    internal const int KerbPurgeTicketCacheMessage = 6;
    internal const int KerbQueryTicketCacheExMessage = 14;
    internal const int KerbPurgeTicketCacheExMessage = 15;
    internal const int KerbAddExtraCredentialsMessage = 17;
    internal const int KerbQueryTicketCacheEx3Message = 25;

    internal const uint KerbRequestAddCredential = 1;
    internal const uint KerbRequestReplaceCredential = 2;
    internal const uint KerbRequestRemoveCredential = 4;

    internal const uint KerbPurgeAllTickets = 1;

    internal const uint StatusSuccess = 0x00000000;
    internal const uint StatusObjectNameCollision = 0xC0000035;
    internal const uint StatusObjectNameNotFound = 0xC0000034;

    [StructLayout(LayoutKind.Sequential)]
    internal struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct LSA_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct LSA_UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct KERB_ADD_CREDENTIALS_REQUEST
    {
        public int MessageType;
        public LSA_UNICODE_STRING UserName;
        public LSA_UNICODE_STRING DomainName;
        public LSA_UNICODE_STRING Password;
        public LUID LogonId;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct KERB_QUERY_TKT_CACHE_REQUEST
    {
        public int MessageType;
        public LUID LogonId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct KERB_PURGE_TKT_CACHE_REQUEST
    {
        public int MessageType;
        public LUID LogonId;
        public LSA_UNICODE_STRING ServerName;
        public LSA_UNICODE_STRING RealmName;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct KERB_TICKET_CACHE_INFO_EX3
    {
        public LSA_UNICODE_STRING ClientName;
        public LSA_UNICODE_STRING ClientRealm;
        public LSA_UNICODE_STRING ServerName;
        public LSA_UNICODE_STRING ServerRealm;
        public long StartTime;
        public long EndTime;
        public long RenewTime;
        public int EncryptionType;
        public uint TicketFlags;
        public uint SessionKeyType;
        public uint BranchId;
        public uint CacheFlags;
        public LSA_UNICODE_STRING KdcCalled;
    }

    [DllImport("secur32.dll", SetLastError = false)]
    internal static extern uint LsaConnectUntrusted(out IntPtr lsaHandle);

    [DllImport("secur32.dll", SetLastError = false)]
    internal static extern uint LsaDeregisterLogonProcess(IntPtr lsaHandle);

    [DllImport("secur32.dll", SetLastError = false)]
    internal static extern uint LsaLookupAuthenticationPackage(
        IntPtr lsaHandle,
        ref LSA_STRING packageName,
        out uint authenticationPackage);

    [DllImport("secur32.dll", SetLastError = false)]
    internal static extern uint LsaCallAuthenticationPackage(
        IntPtr lsaHandle,
        uint authenticationPackage,
        IntPtr protocolSubmitBuffer,
        uint submitBufferLength,
        out IntPtr protocolReturnBuffer,
        out uint returnBufferLength,
        out uint protocolStatus);

    [DllImport("secur32.dll", SetLastError = false)]
    internal static extern uint LsaFreeReturnBuffer(IntPtr buffer);

    [DllImport("advapi32.dll", SetLastError = false)]
    internal static extern uint LsaNtStatusToWinError(uint status);

    internal static string ReadUnicodeString(in LSA_UNICODE_STRING str)
    {
        if (str.Length == 0 || str.Buffer == IntPtr.Zero)
            return string.Empty;

        return Marshal.PtrToStringUni(str.Buffer, str.Length / 2) ?? string.Empty;
    }
}
