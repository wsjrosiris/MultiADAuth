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
            var storedSecret = ReadShadowSecret(localUser);
            if (string.IsNullOrEmpty(storedSecret))
            {
                throw new InvalidOperationException(
                    $"Dem Konto '{upn}' ist '{localUser}' zugewiesen, aber es ist kein lokales Passwort hinterlegt.");
            }
            return new ProvisionedLocalAccount(".", localUser, storedSecret, ResolveUserSid(localUser));
        }

        if ((_registry.GetDword(LockscreenBase, "AutoProvisionLocalShadowAccount") ?? 1) != 1)
        {
            throw new InvalidOperationException(
                $"Kein lokales Zielkonto für '{upn}' gemappt und automatisches Shadow-Provisioning ist deaktiviert.");
        }

        localUser = BuildDeterministicShadowUsername(samAccount, realm);
        var secret = ReadShadowSecret(localUser);

        if (string.IsNullOrEmpty(secret))
        {
            secret = GenerateStrongPassword();
            EnsureLocalUserWithPassword(localUser, upn, secret);
            SaveShadowSecret(localUser, secret);
        }
        else
        {
            // Ensure account still exists (and sync password if needed)
            EnsureLocalUserWithPassword(localUser, upn, secret);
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

        try
        {
            var plain = ProtectedData.Unprotect(Convert.FromBase64String(b64), SecretEntropy, DataProtectionScope.LocalMachine);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
    }

    private void SaveShadowSecret(string localUser, string password)
    {
        var cipher = ProtectedData.Protect(Encoding.UTF8.GetBytes(password), SecretEntropy, DataProtectionScope.LocalMachine);
        _registry.SetString(ShadowSecretsBase, localUser.ToLowerInvariant(), Convert.ToBase64String(cipher));
    }

    private static string GenerateStrongPassword()
    {
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        const string lower = "abcdefghijkmnopqrstuvwxyz";
        const string digits = "23456789";
        const string special = "!@#$%^&*-_+=";
        var all = upper + lower + digits + special;

        var chars = new char[28];
        chars[0] = upper[RandomNumberGenerator.GetInt32(upper.Length)];
        chars[1] = lower[RandomNumberGenerator.GetInt32(lower.Length)];
        chars[2] = digits[RandomNumberGenerator.GetInt32(digits.Length)];
        chars[3] = special[RandomNumberGenerator.GetInt32(special.Length)];
        for (int i = 4; i < chars.Length; i++)
            chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];

        RandomNumberGenerator.Shuffle(chars);
        return new string(chars);
    }

    private static void EnsureLocalUserWithPassword(string localUser, string upn, string password)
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

    private static string ResolveUserSid(string localUser)
    {
        try
        {
            var account = new NTAccount(Environment.MachineName, localUser);
            var sid = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
            return sid.Value;
        }
        catch
        {
            return string.Empty;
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

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserAdd(string? servername, int level, ref USER_INFO_1 buf, out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserSetInfo(string? servername, string username, int level, ref USER_INFO_1003 buf, out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetLocalGroupAddMembers(string? servername, string groupname, int level, ref LOCALGROUP_MEMBERS_INFO_3 buf, int totalentries);
}
