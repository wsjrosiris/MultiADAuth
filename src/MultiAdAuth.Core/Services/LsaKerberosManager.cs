using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Native;

namespace MultiAdAuth.Core.Services;

public sealed record LsaOperationResult(bool Success, uint NtStatus, string Message);

/// <summary>
/// Manages Kerberos extra credentials and ticket cache inspection in the current Windows LSA logon session
/// without injecting any custom DLL into lsass.exe (fully compatible with Credential Guard / RunAsPPL).
/// </summary>
public sealed class LsaKerberosManager
{
    public LsaOperationResult AddOrUpdateExtraCredential(string userName, string domainName, string password)
    {
        if (string.IsNullOrWhiteSpace(userName))
            return new LsaOperationResult(false, 0xC000000D, "Username cannot be empty.");
        if (string.IsNullOrWhiteSpace(domainName))
            return new LsaOperationResult(false, 0xC000000D, "Domain/Realm cannot be empty.");

        return WithKerberosPackage((lsaHandle, authPackage) =>
        {
            var res = CallAddExtraCredentials(
                lsaHandle,
                authPackage,
                userName,
                domainName,
                password,
                LsaKerberosInterop.KerbRequestAddCredential);

            if (!res.Success && res.NtStatus == LsaKerberosInterop.StatusObjectNameCollision)
            {
                res = CallAddExtraCredentials(
                    lsaHandle,
                    authPackage,
                    userName,
                    domainName,
                    password,
                    LsaKerberosInterop.KerbRequestReplaceCredential);
            }

            return res;
        });
    }

    public LsaOperationResult RemoveExtraCredential(string userName, string domainName)
    {
        if (string.IsNullOrWhiteSpace(userName) || string.IsNullOrWhiteSpace(domainName))
            return new LsaOperationResult(true, 0, "Nothing to remove.");

        return WithKerberosPackage((lsaHandle, authPackage) =>
        {
            var res = CallAddExtraCredentials(
                lsaHandle,
                authPackage,
                userName,
                domainName,
                password: null,
                LsaKerberosInterop.KerbRequestRemoveCredential);

            if (!res.Success && res.NtStatus == LsaKerberosInterop.StatusObjectNameNotFound)
            {
                return new LsaOperationResult(true, 0, "Credential was not present in LSA session.");
            }

            return res;
        });
    }

    public LsaOperationResult PurgeRealmTickets(string realmName)
    {
        if (string.IsNullOrWhiteSpace(realmName))
            return new LsaOperationResult(false, 0xC000000D, "Realm cannot be empty.");

        return WithKerberosPackage((lsaHandle, authPackage) =>
        {
            var realmBytes = Encoding.Unicode.GetBytes(realmName.Trim().ToUpperInvariant());
            var headerSize = Marshal.SizeOf<LsaKerberosInterop.KERB_PURGE_TKT_CACHE_REQUEST>();
            var totalSize = headerSize + realmBytes.Length + 2;
            var buffer = Marshal.AllocHGlobal(totalSize);

            try
            {
                ZeroNativeMemory(buffer, totalSize);
                var realmPtr = IntPtr.Add(buffer, headerSize);
                Marshal.Copy(realmBytes, 0, realmPtr, realmBytes.Length);

                var request = new LsaKerberosInterop.KERB_PURGE_TKT_CACHE_REQUEST
                {
                    MessageType = LsaKerberosInterop.KerbPurgeTicketCacheMessage,
                    LogonId = default,
                    ServerName = default,
                    RealmName = new LsaKerberosInterop.LSA_UNICODE_STRING
                    {
                        Length = (ushort)realmBytes.Length,
                        MaximumLength = (ushort)(realmBytes.Length + 2),
                        Buffer = realmPtr
                    }
                };
                Marshal.StructureToPtr(request, buffer, false);

                var status = LsaKerberosInterop.LsaCallAuthenticationPackage(
                    lsaHandle,
                    authPackage,
                    buffer,
                    (uint)totalSize,
                    out var returnBuffer,
                    out _,
                    out var protocolStatus);

                if (returnBuffer != IntPtr.Zero)
                    LsaKerberosInterop.LsaFreeReturnBuffer(returnBuffer);

                if (status != LsaKerberosInterop.StatusSuccess)
                    return FailFromNtStatus(status, "LsaCallAuthenticationPackage(Purge)");

                if (protocolStatus != LsaKerberosInterop.StatusSuccess &&
                    protocolStatus != LsaKerberosInterop.StatusObjectNameNotFound)
                {
                    return FailFromNtStatus(protocolStatus, "KerbPurgeTicketCache");
                }

                return new LsaOperationResult(true, 0, $"Purged Kerberos tickets for realm {realmName}.");
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        });
    }

    public IReadOnlyList<KerberosTicketInfo> QueryTicketCache()
    {
        var tickets = new List<KerberosTicketInfo>();

        WithKerberosPackage((lsaHandle, authPackage) =>
        {
            var request = new LsaKerberosInterop.KERB_QUERY_TKT_CACHE_REQUEST
            {
                MessageType = LsaKerberosInterop.KerbQueryTicketCacheEx3Message,
                LogonId = default
            };

            var reqSize = Marshal.SizeOf<LsaKerberosInterop.KERB_QUERY_TKT_CACHE_REQUEST>();
            var reqPtr = Marshal.AllocHGlobal(reqSize);
            try
            {
                Marshal.StructureToPtr(request, reqPtr, false);

                var status = LsaKerberosInterop.LsaCallAuthenticationPackage(
                    lsaHandle,
                    authPackage,
                    reqPtr,
                    (uint)reqSize,
                    out var returnBuffer,
                    out var returnLength,
                    out var protocolStatus);

                if (status != LsaKerberosInterop.StatusSuccess ||
                    protocolStatus != LsaKerberosInterop.StatusSuccess ||
                    returnBuffer == IntPtr.Zero ||
                    returnLength < 8)
                {
                    if (returnBuffer != IntPtr.Zero)
                        LsaKerberosInterop.LsaFreeReturnBuffer(returnBuffer);
                    return new LsaOperationResult(false, status != 0 ? status : protocolStatus, "QueryTicketCache failed.");
                }

                try
                {
                    var count = Marshal.ReadInt32(returnBuffer, 4);
                    var entrySize = Marshal.SizeOf<LsaKerberosInterop.KERB_TICKET_CACHE_INFO_EX3>();
                    var baseOffset = 8; // MessageType (4) + CountOfTickets (4)

                    for (int i = 0; i < count; i++)
                    {
                        var itemPtr = IntPtr.Add(returnBuffer, baseOffset + (i * entrySize));
                        var entry = Marshal.PtrToStructure<LsaKerberosInterop.KERB_TICKET_CACHE_INFO_EX3>(itemPtr);

                        tickets.Add(new KerberosTicketInfo
                        {
                            ClientName = LsaKerberosInterop.ReadUnicodeString(entry.ClientName),
                            ClientRealm = LsaKerberosInterop.ReadUnicodeString(entry.ClientRealm),
                            ServerName = LsaKerberosInterop.ReadUnicodeString(entry.ServerName),
                            ServerRealm = LsaKerberosInterop.ReadUnicodeString(entry.ServerRealm),
                            StartTimeUtc = SafeFromFileTime(entry.StartTime),
                            EndTimeUtc = SafeFromFileTime(entry.EndTime),
                            RenewTimeUtc = SafeFromFileTime(entry.RenewTime),
                            EncryptionType = entry.EncryptionType,
                            TicketFlags = entry.TicketFlags,
                            KdcCalled = LsaKerberosInterop.ReadUnicodeString(entry.KdcCalled)
                        });
                    }
                }
                finally
                {
                    LsaKerberosInterop.LsaFreeReturnBuffer(returnBuffer);
                }

                return new LsaOperationResult(true, 0, "OK");
            }
            finally
            {
                Marshal.FreeHGlobal(reqPtr);
            }
        });

        return tickets;
    }

    private static LsaOperationResult CallAddExtraCredentials(
        IntPtr lsaHandle,
        uint authPackage,
        string userName,
        string domainName,
        string? password,
        uint flags)
    {
        var userBytes = Encoding.Unicode.GetBytes(userName);
        var domainBytes = Encoding.Unicode.GetBytes(domainName);
        var passBytes = password is not null ? Encoding.Unicode.GetBytes(password) : [];

        var headerSize = Marshal.SizeOf<LsaKerberosInterop.KERB_ADD_CREDENTIALS_REQUEST>();
        var totalSize = headerSize + userBytes.Length + 2 + domainBytes.Length + 2 + (passBytes.Length > 0 ? passBytes.Length + 2 : 0);
        var buffer = Marshal.AllocHGlobal(totalSize);

        try
        {
            ZeroNativeMemory(buffer, totalSize);

            var offset = headerSize;
            var userPtr = IntPtr.Add(buffer, offset);
            Marshal.Copy(userBytes, 0, userPtr, userBytes.Length);
            offset += userBytes.Length + 2;

            var domainPtr = IntPtr.Add(buffer, offset);
            Marshal.Copy(domainBytes, 0, domainPtr, domainBytes.Length);
            offset += domainBytes.Length + 2;

            var passPtr = IntPtr.Zero;
            if (passBytes.Length > 0)
            {
                passPtr = IntPtr.Add(buffer, offset);
                Marshal.Copy(passBytes, 0, passPtr, passBytes.Length);
            }

            var request = new LsaKerberosInterop.KERB_ADD_CREDENTIALS_REQUEST
            {
                MessageType = LsaKerberosInterop.KerbAddExtraCredentialsMessage,
                UserName = new LsaKerberosInterop.LSA_UNICODE_STRING
                {
                    Length = (ushort)userBytes.Length,
                    MaximumLength = (ushort)(userBytes.Length + 2),
                    Buffer = userPtr
                },
                DomainName = new LsaKerberosInterop.LSA_UNICODE_STRING
                {
                    Length = (ushort)domainBytes.Length,
                    MaximumLength = (ushort)(domainBytes.Length + 2),
                    Buffer = domainPtr
                },
                Password = new LsaKerberosInterop.LSA_UNICODE_STRING
                {
                    Length = (ushort)passBytes.Length,
                    MaximumLength = passBytes.Length > 0 ? (ushort)(passBytes.Length + 2) : (ushort)0,
                    Buffer = passPtr
                },
                LogonId = default,
                Flags = flags
            };

            Marshal.StructureToPtr(request, buffer, false);

            var status = LsaKerberosInterop.LsaCallAuthenticationPackage(
                lsaHandle,
                authPackage,
                buffer,
                (uint)totalSize,
                out var returnBuffer,
                out _,
                out var protocolStatus);

            if (returnBuffer != IntPtr.Zero)
                LsaKerberosInterop.LsaFreeReturnBuffer(returnBuffer);

            if (status != LsaKerberosInterop.StatusSuccess)
                return FailFromNtStatus(status, "LsaCallAuthenticationPackage(AddExtraCredentials)");

            if (protocolStatus != LsaKerberosInterop.StatusSuccess)
                return FailFromNtStatus(protocolStatus, "KerbAddExtraCredentials");

            return new LsaOperationResult(true, 0, $"LSA Kerberos extra credential updated for {userName}@{domainName}.");
        }
        finally
        {
            Array.Clear(passBytes);
            ZeroNativeMemory(buffer, totalSize);
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static LsaOperationResult WithKerberosPackage(Func<IntPtr, uint, LsaOperationResult> action)
    {
        var status = LsaKerberosInterop.LsaConnectUntrusted(out var lsaHandle);
        if (status != LsaKerberosInterop.StatusSuccess)
            return FailFromNtStatus(status, "LsaConnectUntrusted");

        var pkgBytes = Encoding.ASCII.GetBytes(LsaKerberosInterop.KerberosPackageName);
        var pkgBuffer = Marshal.AllocHGlobal(pkgBytes.Length + 1);
        try
        {
            ZeroNativeMemory(pkgBuffer, pkgBytes.Length + 1);
            Marshal.Copy(pkgBytes, 0, pkgBuffer, pkgBytes.Length);

            var pkgStr = new LsaKerberosInterop.LSA_STRING
            {
                Length = (ushort)pkgBytes.Length,
                MaximumLength = (ushort)(pkgBytes.Length + 1),
                Buffer = pkgBuffer
            };

            status = LsaKerberosInterop.LsaLookupAuthenticationPackage(lsaHandle, ref pkgStr, out var authPackage);
            if (status != LsaKerberosInterop.StatusSuccess)
                return FailFromNtStatus(status, "LsaLookupAuthenticationPackage(Kerberos)");

            return action(lsaHandle, authPackage);
        }
        finally
        {
            Marshal.FreeHGlobal(pkgBuffer);
            LsaKerberosInterop.LsaDeregisterLogonProcess(lsaHandle);
        }
    }

    private static LsaOperationResult FailFromNtStatus(uint ntStatus, string operation)
    {
        var winErr = LsaKerberosInterop.LsaNtStatusToWinError(ntStatus);
        var msg = new Win32Exception((int)winErr).Message;
        return new LsaOperationResult(false, ntStatus, $"{operation} failed (NTSTATUS 0x{ntStatus:X8}, Win32 {winErr}): {msg}");
    }

    private static DateTimeOffset SafeFromFileTime(long fileTime)
    {
        if (fileTime <= 0)
            return DateTimeOffset.MinValue;
        try
        {
            return DateTimeOffset.FromFileTime(fileTime);
        }
        catch
        {
            return DateTimeOffset.MinValue;
        }
    }

    private static void ZeroNativeMemory(IntPtr ptr, int length)
    {
        var zeros = new byte[length];
        Marshal.Copy(zeros, 0, ptr, length);
    }
}
