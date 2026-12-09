using System.DirectoryServices.Protocols;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Service.Services;

public sealed record AdAuthVerificationResult(
    bool Success,
    string VerifiedUpn,
    string VerifiedSamAccount,
    string VerifiedRealm,
    string DnsDomain,
    List<string> DiscoveredKdcs,
    string Message);

public interface IAdAuthenticator
{
    Task<AdAuthVerificationResult> AuthenticateAsync(
        string domain,
        string username,
        string password,
        IReadOnlyList<string>? configuredKdcs = null,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Verifies user credentials directly against an untrusted Active Directory Domain Controller via LDAP(S) Bind,
/// with optional DPAPI-protected offline verifier cache for already-authenticated users.
/// </summary>
public sealed class LdapAdAuthenticator : IAdAuthenticator
{
    private const string LockscreenRegBase = @"SOFTWARE\MultiAdAuth\Lockscreen";
    private const string OfflineCacheBase = @"SOFTWARE\MultiAdAuth\Lockscreen\OfflineCache";
    private static readonly byte[] OfflineEntropy = "MultiAdAuth.OfflineVerifier.v1"u8.ToArray();

    private readonly AdDiscoveryService _discovery;
    private readonly IRegistryStore _registry;

    public LdapAdAuthenticator(AdDiscoveryService discovery, IRegistryStore registry)
    {
        _discovery = discovery;
        _registry = registry;
    }

    public async Task<AdAuthVerificationResult> AuthenticateAsync(
        string domain,
        string username,
        string password,
        IReadOnlyList<string>? configuredKdcs = null,
        CancellationToken cancellationToken = default)
    {
        var de = IsGermanLockscreenLanguage();
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
        {
            return new AdAuthVerificationResult(false, string.Empty, string.Empty, string.Empty, string.Empty, [],
                de ? "Benutzername und Passwort dürfen nicht leer sein." : "Username and password must not be empty.");
        }

        string effectiveUser;
        string effectiveDomain;
        if (username.Contains('@') || username.Contains('\\'))
        {
            (effectiveUser, effectiveDomain) = AdProfile.ParseIdentity(username, domain);
        }
        else
        {
            effectiveUser = username.Trim();
            effectiveDomain = domain.Trim();
        }

        if (string.IsNullOrWhiteSpace(effectiveDomain))
        {
            return new AdAuthVerificationResult(false, string.Empty, string.Empty, string.Empty, string.Empty, [],
                de ? "Bitte eine Ziel-Domäne auswählen oder als UPN (user@domain.tld) anmelden."
                   : "Please select or enter a target domain, or sign in using a UPN (user@domain.tld).");
        }

        var dnsDomain = effectiveDomain.ToLowerInvariant();
        var realm = effectiveDomain.ToUpperInvariant();
        var upn = $"{effectiveUser}@{dnsDomain}";

        // Collect candidate DC / KDC targets
        var targets = new List<string>();
        if (configuredKdcs is not null)
            targets.AddRange(configuredKdcs.Where(k => !string.IsNullOrWhiteSpace(k)));

        var kdcFromReg = _registry.GetMultiString($@"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Domains\{realm}", "KdcNames");
        targets.AddRange(kdcFromReg);

        var disc = await _discovery.DiscoverAsync(dnsDomain, cancellationToken).ConfigureAwait(false);
        targets.AddRange(disc.LdapEndpoints.Select(e => e.Host));
        targets.AddRange(disc.KdcEndpoints.Select(e => e.Host));
        targets.Add(dnsDomain); // Fallback to domain A-record round-robin

        var distinctTargets = targets.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        Exception? lastNetworkError = null;
        foreach (var host in distinctTargets)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // 1) Try LDAP over 389 with Negotiate (SSPI encrypted/signed bind without requiring local CA trust)
            var (ok, invalidCreds, err) = TryLdapBind(host, 389, useSsl: false, AuthType.Negotiate, effectiveUser, dnsDomain, password);
            if (ok)
            {
                SaveOfflineVerifierIfEnabled(upn, password);
                return new AdAuthVerificationResult(true, upn, effectiveUser, realm, dnsDomain, distinctTargets,
                    de ? "AD-Anmeldung erfolgreich." : "AD authentication succeeded.");
            }
            if (invalidCreds)
            {
                return new AdAuthVerificationResult(false, upn, effectiveUser, realm, dnsDomain, distinctTargets,
                    de ? "Ungültiger Benutzername oder falsches Passwort für diese AD-Domäne."
                       : "Invalid username or password for this AD domain.");
            }

            // 2) Try LDAPS over 636
            (ok, invalidCreds, err) = TryLdapBind(host, 636, useSsl: true, AuthType.Negotiate, effectiveUser, dnsDomain, password);
            if (ok)
            {
                SaveOfflineVerifierIfEnabled(upn, password);
                return new AdAuthVerificationResult(true, upn, effectiveUser, realm, dnsDomain, distinctTargets,
                    de ? "AD-Anmeldung (LDAPS) erfolgreich." : "AD authentication (LDAPS) succeeded.");
            }
            if (invalidCreds)
            {
                return new AdAuthVerificationResult(false, upn, effectiveUser, realm, dnsDomain, distinctTargets,
                    de ? "Ungültiger Benutzername oder falsches Passwort für diese AD-Domäne."
                       : "Invalid username or password for this AD domain.");
            }

            lastNetworkError = err;
        }

        // Optional offline cached fallback if DC unreachable
        if (TryVerifyOffline(upn, password))
        {
            return new AdAuthVerificationResult(true, upn, effectiveUser, realm, dnsDomain, distinctTargets,
                de ? "Offline-Anmeldung (zwischengespeicherte AD-Anmeldedaten) erfolgreich."
                   : "Offline sign-in (cached AD credentials) succeeded.");
        }

        return new AdAuthVerificationResult(
            false,
            upn,
            effectiveUser,
            realm,
            dnsDomain,
            distinctTargets,
            de ? $"Kein Domain Controller für '{dnsDomain}' erreichbar ({lastNetworkError?.Message ?? "Netzwerk/DNS prüfen"})."
               : $"No Domain Controller reachable for '{dnsDomain}' ({lastNetworkError?.Message ?? "check network/DNS"}).");
    }

    private bool IsGermanLockscreenLanguage()
    {
        var configured = _registry.GetString(LockscreenRegBase, "Language");
        if (AppLanguage.TryParse(configured, out var kind))
            return kind == AppLanguageKind.German;

        return System.Globalization.CultureInfo.InstalledUICulture.TwoLetterISOLanguageName
            .Equals("de", StringComparison.OrdinalIgnoreCase);
    }

    private static (bool Success, bool InvalidCredentials, Exception? Error) TryLdapBind(
        string host,
        int port,
        bool useSsl,
        AuthType authType,
        string user,
        string domain,
        string password)
    {
        try
        {
            var identifier = new LdapDirectoryIdentifier(host, port, fullyQualifiedDnsHostName: false, connectionless: false);
            using var connection = new LdapConnection(identifier)
            {
                AuthType = authType,
                Timeout = TimeSpan.FromSeconds(5)
            };
            connection.SessionOptions.ProtocolVersion = 3;
            connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;

            if (useSsl)
            {
                connection.SessionOptions.SecureSocketLayer = true;
            }
            else
            {
                connection.SessionOptions.Signing = true;
                connection.SessionOptions.Sealing = true;
            }

            connection.Bind(new NetworkCredential(user, password, domain));
            return (true, false, null);
        }
        catch (LdapException ex) when (ex.ErrorCode == 49) // LDAP_INVALID_CREDENTIALS
        {
            return (false, true, ex);
        }
        catch (Exception ex)
        {
            return (false, false, ex);
        }
    }

    private void SaveOfflineVerifierIfEnabled(string upn, string password)
    {
        if ((_registry.GetDword(LockscreenRegBase, "AllowOfflineCachedLogon") ?? 1) != 1)
            return;

        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
        var payload = $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
        var cipher = ProtectedData.Protect(Encoding.UTF8.GetBytes(payload), OfflineEntropy, DataProtectionScope.LocalMachine);
        _registry.SetString(OfflineCacheBase, upn.ToLowerInvariant(), Convert.ToBase64String(cipher));
    }

    private bool TryVerifyOffline(string upn, string password)
    {
        if ((_registry.GetDword(LockscreenRegBase, "AllowOfflineCachedLogon") ?? 1) != 1)
            return false;

        var cipherB64 = _registry.GetString(OfflineCacheBase, upn.ToLowerInvariant());
        if (string.IsNullOrWhiteSpace(cipherB64))
            return false;

        try
        {
            var plainBytes = ProtectedData.Unprotect(Convert.FromBase64String(cipherB64), OfflineEntropy, DataProtectionScope.LocalMachine);
            var payload = Encoding.UTF8.GetString(plainBytes);
            var parts = payload.Split(':');
            if (parts.Length != 2)
                return false;

            var salt = Convert.FromBase64String(parts[0]);
            var expected = Convert.FromBase64String(parts[1]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch
        {
            return false;
        }
    }
}
