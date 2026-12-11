using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Native;

namespace MultiAdAuth.Core.Services;

/// <summary>
/// Synchronizes session-scoped domain credentials into Windows Credential Manager
/// for protocols that rely on CredMan / NTLM fallback / SMB / RDP (TERMSRV).
/// Only credentials tagged with the MultiAdAuth comment prefix are ever modified or deleted.
/// </summary>
public sealed class CredentialManagerSync
{
    public const string ManagedCommentPrefix = "MultiAdAuth:";

    public int SyncProfileCredentials(AdProfile profile, string password)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var targets = BuildTargetNames(profile);
        var comment = $"{ManagedCommentPrefix}{profile.Id:N}";
        var userName = profile.GetCredentialManagerUserName();
        var written = 0;

        foreach (var target in targets)
        {
            WriteDomainPasswordCredential(target, userName, password, comment);
            written++;
        }

        return written;
    }

    public int CleanupProfile(Guid profileId)
    {
        var expectedPrefix = $"{ManagedCommentPrefix}{profileId:N}";
        return DeleteManagedWhere(comment => comment.Equals(expectedPrefix, StringComparison.OrdinalIgnoreCase));
    }

    public int CleanupAllManaged()
    {
        return DeleteManagedWhere(comment => comment.StartsWith(ManagedCommentPrefix, StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<(string TargetName, string UserName, string Comment)> ListManagedCredentials()
    {
        var list = new List<(string, string, string)>();
        if (!CredManInterop.CredEnumerate(null, 0, out var count, out var pCreds) || pCreds == IntPtr.Zero)
            return list;

        try
        {
            var ptrSize = IntPtr.Size;
            for (int i = 0; i < count; i++)
            {
                var pCred = Marshal.ReadIntPtr(pCreds, i * ptrSize);
                if (pCred == IntPtr.Zero)
                    continue;

                var cred = Marshal.PtrToStructure<CredManInterop.CREDENTIALW>(pCred);
                var comment = cred.Comment != IntPtr.Zero ? Marshal.PtrToStringUni(cred.Comment) ?? string.Empty : string.Empty;
                if (!comment.StartsWith(ManagedCommentPrefix, StringComparison.OrdinalIgnoreCase))
                    continue;

                var target = cred.TargetName != IntPtr.Zero ? Marshal.PtrToStringUni(cred.TargetName) ?? string.Empty : string.Empty;
                var user = cred.UserName != IntPtr.Zero ? Marshal.PtrToStringUni(cred.UserName) ?? string.Empty : string.Empty;
                list.Add((target, user, comment));
            }
        }
        finally
        {
            CredManInterop.CredFree(pCreds);
        }

        return list;
    }

    public static IReadOnlyList<string> BuildTargetNames(AdProfile profile)
    {
        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in profile.HostPatterns)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            var p = raw.Trim().TrimEnd('.').ToLowerInvariant();
            if (string.IsNullOrEmpty(p) || p == "*")
                continue;

            if (p.StartsWith('.'))
                p = "*" + p;

            targets.Add(p);
            // Windows CredWriteW only accepts exact hostnames for TERMSRV/<host> (wildcards/ports/paths fail with ERROR_INVALID_PARAMETER)
            if (!p.Contains('*') && !p.Contains(':') && !p.Contains('/') && !p.Contains('\\'))
            {
                targets.Add($"TERMSRV/{p}");
            }
        }

        if (!string.IsNullOrWhiteSpace(profile.DnsDomain))
        {
            var d = profile.DnsDomain.Trim().TrimEnd('.').ToLowerInvariant();
            targets.Add($"*.{d}");
            targets.Add(d);
        }

        return targets.OrderBy(t => t, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void WriteDomainPasswordCredential(string targetName, string userName, string password, string comment)
    {
        var passBytes = Encoding.Unicode.GetBytes(password);
        if (passBytes.Length > 512)
        {
            Array.Clear(passBytes);
            throw new ArgumentException("Password exceeds Windows Credential Manager 512-byte limit.", nameof(password));
        }

        IntPtr pTarget = IntPtr.Zero;
        IntPtr pUser = IntPtr.Zero;
        IntPtr pComment = IntPtr.Zero;
        IntPtr pBlob = IntPtr.Zero;

        try
        {
            pTarget = Marshal.StringToHGlobalUni(targetName);
            pUser = Marshal.StringToHGlobalUni(userName);
            pComment = Marshal.StringToHGlobalUni(comment);
            if (passBytes.Length > 0)
            {
                pBlob = Marshal.AllocHGlobal(passBytes.Length);
                Marshal.Copy(passBytes, 0, pBlob, passBytes.Length);
            }

            var cred = new CredManInterop.CREDENTIALW
            {
                Flags = 0,
                Type = CredManInterop.CredTypeDomainPassword,
                TargetName = pTarget,
                Comment = pComment,
                CredentialBlobSize = (uint)passBytes.Length,
                CredentialBlob = pBlob,
                Persist = CredManInterop.CredPersistSession,
                AttributeCount = 0,
                Attributes = IntPtr.Zero,
                TargetAlias = IntPtr.Zero,
                UserName = pUser
            };

            if (!CredManInterop.CredWrite(ref cred, 0))
            {
                var err = Marshal.GetLastWin32Error();
                throw new Win32Exception(err, $"CredWriteW failed for target '{targetName}'.");
            }
        }
        finally
        {
            if (pBlob != IntPtr.Zero)
            {
                var zeros = new byte[passBytes.Length];
                Marshal.Copy(zeros, 0, pBlob, passBytes.Length);
                Marshal.FreeHGlobal(pBlob);
            }
            Array.Clear(passBytes);
            if (pTarget != IntPtr.Zero) Marshal.FreeHGlobal(pTarget);
            if (pUser != IntPtr.Zero) Marshal.FreeHGlobal(pUser);
            if (pComment != IntPtr.Zero) Marshal.FreeHGlobal(pComment);
        }
    }

    private static int DeleteManagedWhere(Func<string, bool> commentPredicate)
    {
        if (!CredManInterop.CredEnumerate(null, 0, out var count, out var pCreds) || pCreds == IntPtr.Zero)
            return 0;

        var toDelete = new List<(string Target, uint Type)>();
        try
        {
            var ptrSize = IntPtr.Size;
            for (int i = 0; i < count; i++)
            {
                var pCred = Marshal.ReadIntPtr(pCreds, i * ptrSize);
                if (pCred == IntPtr.Zero)
                    continue;

                var cred = Marshal.PtrToStructure<CredManInterop.CREDENTIALW>(pCred);
                var comment = cred.Comment != IntPtr.Zero ? Marshal.PtrToStringUni(cred.Comment) ?? string.Empty : string.Empty;
                if (!commentPredicate(comment))
                    continue;

                var target = cred.TargetName != IntPtr.Zero ? Marshal.PtrToStringUni(cred.TargetName) ?? string.Empty : string.Empty;
                if (!string.IsNullOrEmpty(target))
                    toDelete.Add((target, cred.Type));
            }
        }
        finally
        {
            CredManInterop.CredFree(pCreds);
        }

        var deleted = 0;
        foreach (var (target, type) in toDelete)
        {
            if (CredManInterop.CredDelete(target, type, 0))
                deleted++;
        }

        return deleted;
    }
}
