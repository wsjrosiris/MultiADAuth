using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

public sealed record ProvisionedLocalAccount(
    string LocalDomain,
    string LocalUsername,
    string LocalPassword,
    string LocalUserSid);

public interface ILocalAccountProvisioner
{
    ProvisionedLocalAccount ResolveOrProvisionAccount(string upn, string samAccount, string realm);
}

/// <summary>
/// Maps an authenticated untrusted-AD user to either an explicitly configured local Windows account
/// or an automatically provisioned local shadow account (with DPAPI-LocalMachine managed secret).
/// </summary>
public sealed class WindowsLocalAccountProvisioner : ILocalAccountProvisioner
{
    private const string LockscreenBase = @"SOFTWARE\MultiAdAuth\Lockscreen";
    private const string UserMappingsBase = @"SOFTWARE\MultiAdAuth\Lockscreen\UserMappings";
    private const string ShadowSecretsBase = @"SOFTWARE\MultiAdAuth\Lockscreen\ShadowSecrets";
    private static readonly byte[] SecretEntropy = "MultiAdAuth.ShadowAccount.v1"u8.ToArray();

    private readonly IRegistryStore _registry;

    public WindowsLocalAccountProvisioner(IRegistryStore registry)
    {
        _registry = registry;
    }

    public ProvisionedLocalAccount ResolveOrProvisionAccount(string upn, string samAccount, string realm)
    {
        var normalizedUpn = upn.Trim().ToLowerInvariant();
        var mappedUser = _registry.GetString(UserMappingsBase, normalizedUpn);

        string localUser;
        if (!string.IsNullOrWhiteSpace(mappedUser))
        {
            localUser = mappedUser.Trim();
            EnsureNotLocalAdministrator(localUser);
            var storedSecret = ReadShadowSecret(localUser);
            if (string.IsNullOrEmpty(storedSecret))
            {
                throw new InvalidOperationException(
                    $"Dem Konto '{upn}' ist '{localUser}' zugewiesen, aber es ist kein lokales Passwort hinterlegt.");
            }
            var mappedSid = ResolveUserSid(localUser);
            return new ProvisionedLocalAccount(".", localUser, storedSecret, mappedSid);
        }

        if ((_registry.GetDword(LockscreenBase, "AutoProvisionLocalShadowAccount") ?? 1) != 1)
        {
            throw new InvalidOperationException(
                $"Kein lokales Zielkonto für '{upn}' gemappt und automatisches Shadow-Provisioning ist deaktiviert.");
        }

        localUser = BuildDeterministicShadowUsername(samAccount, realm);
        EnsureNotLocalAdministrator(localUser);
        var secret = ReadShadowSecret(localUser);

        if (string.IsNullOrEmpty(secret))
        {
            secret = GenerateStrongPassword();
            EnsureLocalUserWithPassword(localUser, upn, secret, allowExistingReset: false);
            SaveShadowSecret(localUser, secret);
        }
        else
        {
            // Ensure account still exists (and sync password only when managed secret existed)
            EnsureLocalUserWithPassword(localUser, upn, secret, allowExistingReset: true);
        }

        var sid = ResolveUserSid(localUser);
        return new ProvisionedLocalAccount(".", localUser, secret, sid);
    }

    public static string BuildDeterministicShadowUsername(string samAccount, string realm)
    {
        var sanitized = new StringBuilder();
        foreach (var ch in samAccount.ToLowerInvariant())
        {
            if (char.IsAsciiLetterOrDigit(ch))
                sanitized.Append(ch);
            if (sanitized.Length >= 10)
                break;
        }
        if (sanitized.Length == 0)
            sanitized.Append("user");

        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes($"{samAccount.ToLowerInvariant()}@{realm.ToUpperInvariant()}"));
        var suffix = Convert.ToHexString(hashBytes[..3]).ToLowerInvariant(); // 6 hex chars
        // Max SAM username length is 20 chars: "ma_" (3) + <=10 + "_" (1) + 6 = <= 20 chars
        return $"ma_{sanitized}_{suffix}";
    }

    private string? ReadShadowSecret(string localUser)
    {
        var b64 = _registry.GetString(ShadowSecretsBase, localUser.ToLowerInvariant());
        if (string.IsNullOrWhiteSpace(b64))
            return null;

        byte[]? plain = null;
        try
        {
            var cipher = Convert.FromBase64String(b64);
            try
            {
                plain = ProtectedData.Unprotect(cipher, SecretEntropy, DataProtectionScope.CurrentUser);
            }
            catch (CryptographicException)
            {
                // Migrate legacy LocalMachine-protected entry
                plain = ProtectedData.Unprotect(cipher, SecretEntropy, DataProtectionScope.LocalMachine);
                _registry.EnsureAdminOnlySubKey(ShadowSecretsBase);
                var upgraded = ProtectedData.Protect(plain, SecretEntropy, DataProtectionScope.CurrentUser);
                _registry.SetString(ShadowSecretsBase, localUser.ToLowerInvariant(), Convert.ToBase64String(upgraded));
            }
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (plain is not null)
                CryptographicOperations.ZeroMemory(plain);
        }
    }

    private void SaveShadowSecret(string localUser, string password)
    {
        _registry.EnsureAdminOnlySubKey(ShadowSecretsBase);
        var plainBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            var cipher = ProtectedData.Protect(plainBytes, SecretEntropy, DataProtectionScope.CurrentUser);
            _registry.SetString(ShadowSecretsBase, localUser.ToLowerInvariant(), Convert.ToBase64String(cipher));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private static string GenerateStrongPassword()
    {
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        const string lower = "abcdefghijkmnopqrstuvwxyz";
        const string digits = "23456789";
        const string special = "!@#$%^&*-_+=";
        var all = upper + lower + digits + special;

        var chars = new char[28];
        try
        {
            chars[0] = upper[RandomNumberGenerator.GetInt32(upper.Length)];
            chars[1] = lower[RandomNumberGenerator.GetInt32(lower.Length)];
            chars[2] = digits[RandomNumberGenerator.GetInt32(digits.Length)];
            chars[3] = special[RandomNumberGenerator.GetInt32(special.Length)];
            for (int i = 4; i < chars.Length; i++)
                chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];

            RandomNumberGenerator.Shuffle(chars);
            return new string(chars);
        }
        finally
        {
            Array.Clear(chars);
        }
    }

    private static void EnsureNotLocalAdministrator(string localUser)
    {
        if (localUser.Equals("Administrator", StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Mapping an untrusted AD user to the built-in Administrator account is blocked.");

        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var adminsGroup = ((NTAccount)adminsSid.Translate(typeof(NTAccount))).Value;
        var slash = adminsGroup.IndexOf('\\');
        if (slash >= 0)
            adminsGroup = adminsGroup[(slash + 1)..];

        if (NetLocalGroupGetMembers(null, adminsGroup, 1, out var bufPtr, -1, out var entriesRead, out _, IntPtr.Zero) == 0 && bufPtr != IntPtr.Zero)
        {
            try
            {
                var elemSize = Marshal.SizeOf<LOCALGROUP_MEMBERS_INFO_1>();
                for (int i = 0; i < entriesRead; i++)
                {
                    var item = Marshal.PtrToStructure<LOCALGROUP_MEMBERS_INFO_1>(IntPtr.Add(bufPtr, i * elemSize));
                    if (!string.IsNullOrEmpty(item.lgrmi1_name) &&
                        item.lgrmi1_name.Equals(localUser, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new UnauthorizedAccessException($"Target local account '{localUser}' is a member of Administrators and cannot be used as a shadow target.");
                    }
                }
            }
            finally
            {
                NetApiBufferFree(bufPtr);
            }
        }
    }

    private static void EnsureLocalUserWithPassword(string localUser, string upn, string password, bool allowExistingReset)
    {
        var info = new USER_INFO_1
        {
            usri1_name = localUser,
            usri1_password = password,
            usri1_password_age = 0,
            usri1_priv = 1, // USER_PRIV_USER
            usri1_home_dir = null,
            usri1_comment = $"Multi-AD Shadow Account ({upn})",
            usri1_flags = 0x0001 | 0x10000, // UF_SCRIPT | UF_DONT_EXPIRE_PASSWD
            usri1_script_path = null
        };

        var status = NetUserAdd(null, 1, ref info, out _);
        if (status == 2224) // NERR_UserExists
        {
            if (!allowExistingReset && !IsManagedShadowAccountComment(localUser))
                throw new InvalidOperationException($"Existing local account '{localUser}' is not managed by MultiAdAuth.");

            var pwInfo = new USER_INFO_1003 { usri1003_password = password };
            var setStatus = NetUserSetInfo(null, localUser, 1003, ref pwInfo, out _);
            if (setStatus != 0)
                throw new Win32Exception(setStatus, $"NetUserSetInfo failed for '{localUser}'.");
        }
        else if (status != 0)
        {
            throw new Win32Exception(status, $"NetUserAdd failed for '{localUser}'.");
        }

        // Add user to built-in Users group (language-independent via WellKnownSidType.BuiltinUsersSid)
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var usersGroupName = ((NTAccount)usersSid.Translate(typeof(NTAccount))).Value;
        var slash = usersGroupName.IndexOf('\\');
        if (slash >= 0)
            usersGroupName = usersGroupName[(slash + 1)..];

        var member = new LOCALGROUP_MEMBERS_INFO_3 { lgrmi3_domainandname = localUser };
        var grpStatus = NetLocalGroupAddMembers(null, usersGroupName, 3, ref member, 1);
        // 0 = OK, 1378 = ERROR_MEMBER_IN_ALIAS (already member)
        if (grpStatus != 0 && grpStatus != 1378)
        {
            throw new Win32Exception(grpStatus, $"NetLocalGroupAddMembers failed for '{localUser}' in '{usersGroupName}'.");
        }
    }

    private static bool IsManagedShadowAccountComment(string localUser)
    {
        if (NetUserGetInfo(null, localUser, 1, out var bufPtr) != 0 || bufPtr == IntPtr.Zero)
            return false;

        try
        {
            var info = Marshal.PtrToStructure<USER_INFO_1>(bufPtr);
            return !string.IsNullOrEmpty(info.usri1_comment) &&
                   info.usri1_comment.StartsWith("Multi-AD Shadow Account (", StringComparison.Ordinal);
        }
        finally
        {
            NetApiBufferFree(bufPtr);
        }
    }

    private static string ResolveUserSid(string localUser)
    {
        try
        {
            var account = new NTAccount(Environment.MachineName, localUser);
            var sid = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
            return sid.Value;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Could not resolve SID for local account '{localUser}'.", ex);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1
    {
        public string usri1_name;
        public string? usri1_password;
        public uint usri1_password_age;
        public uint usri1_priv;
        public string? usri1_home_dir;
        public string? usri1_comment;
        public uint usri1_flags;
        public string? usri1_script_path;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1003
    {
        public string usri1003_password;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_MEMBERS_INFO_3
    {
        public string lgrmi3_domainandname;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_MEMBERS_INFO_1
    {
        public IntPtr lgrmi1_sid;
        public int lgrmi1_sidusage;
        public string? lgrmi1_name;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserAdd(string? servername, int level, ref USER_INFO_1 buf, out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserGetInfo(string? servername, string username, int level, out IntPtr bufptr);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserSetInfo(string? servername, string username, int level, ref USER_INFO_1003 buf, out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetLocalGroupAddMembers(string? servername, string groupname, int level, ref LOCALGROUP_MEMBERS_INFO_3 buf, int totalentries);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetLocalGroupGetMembers(string? servername, string localgroupname, int level, out IntPtr bufptr, int prefmaxlen, out int entriesread, out int totalentries, IntPtr resumehandle);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);
}
