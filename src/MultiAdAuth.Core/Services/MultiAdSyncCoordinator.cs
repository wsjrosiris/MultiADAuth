using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Core.Services;

/// <summary>
/// Coordinates synchronization of all configured untrusted AD profiles across:
/// 1. Privileged system service (Kerberos HostToRealm/Domains, Browser Allowlists, NRPT)
/// 2. Current LSA Kerberos session (KerbAddExtraCredentials)
/// 3. Windows Credential Manager (session-scoped fallback/SMB/RDP targets)
/// </summary>
public sealed class MultiAdSyncCoordinator
{
    private readonly DpapiVault _vault;
    private readonly LsaKerberosManager _lsaManager;
    private readonly CredentialManagerSync _credManSync;

    public MultiAdSyncCoordinator(
        DpapiVault? vault = null,
        LsaKerberosManager? lsaManager = null,
        CredentialManagerSync? credManSync = null)
    {
        _vault = vault ?? new DpapiVault();
        _lsaManager = lsaManager ?? new LsaKerberosManager();
        _credManSync = credManSync ?? new CredentialManagerSync();
    }

    public async Task<SyncReport> SyncAllAsync(CancellationToken cancellationToken = default)
    {
        var profiles = _vault.GetAllProfiles();
        var enabledProfiles = profiles.Where(p => p.Enabled).ToList();
        var realmConfigs = ToRealmSystemConfigs(enabledProfiles);

        var svcResponse = await IpcClient.SendServiceRequestAsync(new ServiceRequest
        {
            Command = ServiceCommand.SyncAll,
            Realms = realmConfigs
        }, cancellationToken: cancellationToken).ConfigureAwait(false);

        var report = new SyncReport
        {
            SyncedAtUtc = DateTimeOffset.UtcNow,
            ServicePolicySynced = svcResponse.Success,
            ServicePolicyMessage = svcResponse.Message
        };

        // Clean disabled profiles from CredMan & LSA
        foreach (var disabled in profiles.Where(p => !p.Enabled))
        {
            _credManSync.CleanupProfile(disabled.Id);
            var (user, domain) = disabled.GetKerberosCredentialIdentity();
            _lsaManager.RemoveExtraCredential(user, domain);
        }

        foreach (var profile in enabledProfiles)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var result = new ProfileSyncResult
            {
                ProfileId = profile.Id,
                Upn = profile.Upn,
                Realm = profile.Realm
            };

            var password = _vault.GetDecryptedPassword(profile.Id);
            if (string.IsNullOrEmpty(password))
            {
                result.LsaKerberosOk = false;
                result.LsaKerberosMessage = "No password stored in DPAPI vault for this profile.";
                result.CredManOk = false;
                result.CredManMessage = "Skipped (no password stored).";
                report.Profiles.Add(result);
                continue;
            }

            if (profile.EnableKerberosInjection)
            {
                var (user, domain) = profile.GetKerberosCredentialIdentity();
                var lsaResult = _lsaManager.AddOrUpdateExtraCredential(user, domain, password);
                result.LsaKerberosOk = lsaResult.Success;
                result.LsaKerberosMessage = lsaResult.Message;
            }
            else
            {
                result.LsaKerberosOk = true;
                result.LsaKerberosMessage = "Kerberos injection disabled by profile.";
            }

            if (profile.EnableCredentialManagerSync)
            {
                try
                {
                    _credManSync.CleanupProfile(profile.Id);
                    var count = _credManSync.SyncProfileCredentials(profile, password);
                    result.CredManOk = true;
                    result.CredManEntriesWritten = count;
                    result.CredManMessage = $"Synced {count} session target(s) to Credential Manager.";
                }
                catch (Exception ex)
                {
                    result.CredManOk = false;
                    result.CredManMessage = ex.Message;
                }
            }
            else
            {
                _credManSync.CleanupProfile(profile.Id);
                result.CredManOk = true;
                result.CredManMessage = "Credential Manager sync disabled by profile.";
            }

            report.Profiles.Add(result);
        }

        return report;
    }

    public async Task<(bool Removed, string Message)> RemoveProfileCompletelyAsync(
        Guid profileId,
        CancellationToken cancellationToken = default)
    {
        var profile = _vault.GetProfile(profileId);
        if (profile is null)
            return (false, "Profile not found.");

        var (user, domain) = profile.GetKerberosCredentialIdentity();
        _lsaManager.RemoveExtraCredential(user, domain);
        _lsaManager.PurgeRealmTickets(profile.Realm);
        _credManSync.CleanupProfile(profileId);
        _vault.RemoveProfile(profileId);

        // Re-sync remaining realms to service so removed realm/patterns are cleaned from HKLM
        var remaining = ToRealmSystemConfigs(_vault.GetAllProfiles().Where(p => p.Enabled));

        var svcResp = await IpcClient.SendServiceRequestAsync(new ServiceRequest
        {
            Command = ServiceCommand.SyncAll,
            Realms = remaining
        }, cancellationToken: cancellationToken).ConfigureAwait(false);

        return (true, svcResp.Success
            ? $"Removed profile '{profile.Upn}' and updated system policies."
            : $"Removed local profile '{profile.Upn}'. Service note: {svcResp.Message}");
    }

    public void PurgeAllSessionCredentials()
    {
        _credManSync.CleanupAllManaged();
        foreach (var profile in _vault.GetAllProfiles())
        {
            var (user, domain) = profile.GetKerberosCredentialIdentity();
            _lsaManager.RemoveExtraCredential(user, domain);
            if (!string.IsNullOrWhiteSpace(profile.Realm))
                _lsaManager.PurgeRealmTickets(profile.Realm);
        }
    }

    private static List<RealmSystemConfig> ToRealmSystemConfigs(IEnumerable<AdProfile> profiles)
        => profiles.Select(p => new RealmSystemConfig
        {
            ProfileId = p.Id,
            Realm = p.Realm,
            DnsDomain = p.DnsDomain,
            HostPatterns = p.HostPatterns,
            KdcAddresses = p.KdcAddresses,
            KdcProxyUrl = p.KdcProxyUrl,
            DnsServers = p.DnsServers,
            EnableBrowserAllowlist = p.EnableBrowserAllowlist,
            EnableNrpt = p.EnableNrpt,
            EnableZoneMap = p.EnableZoneMap,
            EnableWinRmTrustedHosts = p.EnableWinRmTrustedHosts,
            EnableCredSspDelegation = p.EnableCredSspDelegation,
            Enabled = p.Enabled
        }).ToList();
}
