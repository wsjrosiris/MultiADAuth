using System.Security.Principal;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Service.Services;

public sealed class SystemPolicyOrchestrator
{
    private readonly KerberosRegistryConfigurator _kerberos;
    private readonly BrowserPolicyConfigurator _browser;
    private readonly NrptConfigurator _nrpt;
    private readonly WorkgroupProtocolConfigurator _workgroup;
    private readonly LockscreenRegistryConfigurator _lockscreen;
    private readonly IAdAuthenticator _authenticator;
    private readonly ILocalAccountProvisioner _provisioner;
    private readonly LogonHandoffStore _handoffStore;
    private readonly SemaphoreSlim _syncGate = new(1, 1);

    private ServiceStatusInfo _latestStatus;

    public SystemPolicyOrchestrator(
        KerberosRegistryConfigurator kerberos,
        BrowserPolicyConfigurator browser,
        NrptConfigurator nrpt,
        WorkgroupProtocolConfigurator? workgroup = null,
        LockscreenRegistryConfigurator? lockscreen = null,
        IAdAuthenticator? authenticator = null,
        ILocalAccountProvisioner? provisioner = null,
        LogonHandoffStore? handoffStore = null)
    {
        _kerberos = kerberos;
        _browser = browser;
        _nrpt = nrpt;
        var defaultReg = new WindowsRegistryStore();
        _workgroup = workgroup ?? new WorkgroupProtocolConfigurator(defaultReg);
        _lockscreen = lockscreen ?? new LockscreenRegistryConfigurator(defaultReg);
        _authenticator = authenticator ?? new LdapAdAuthenticator(new AdDiscoveryService(), defaultReg);
        _provisioner = provisioner ?? new WindowsLocalAccountProvisioner(defaultReg);
        _handoffStore = handoffStore ?? new LogonHandoffStore();
        _latestStatus = new ServiceStatusInfo
        {
            IsElevated = IsProcessElevated()
        };
    }

    public ServiceResponse HandleRequest(ServiceRequest request, string? callerIdentity = null, bool callerIsPrivileged = true, string? callerSid = null)
        => HandleRequestAsync(request, callerIdentity, callerIsPrivileged, CancellationToken.None, callerSid).GetAwaiter().GetResult();

    public async Task<ServiceResponse> HandleRequestAsync(
        ServiceRequest request,
        string? callerIdentity = null,
        bool callerIsPrivileged = true,
        CancellationToken cancellationToken = default,
        string? callerSid = null)
    {
        // Fast, user-scoped claim does not need the global HKLM sync gate
        if (request.Command == ServiceCommand.ClaimLogonHandoff)
        {
            if (string.IsNullOrWhiteSpace(callerIdentity) && string.IsNullOrWhiteSpace(callerSid))
                return new ServiceResponse { Success = false, Message = "Caller identity could not be verified." };

            var payload = _handoffStore.Claim(callerIdentity ?? string.Empty, callerSid);
            return payload is null
                ? new ServiceResponse { Success = false, Message = "No pending SSO handoff for this user." }
                : new ServiceResponse { Success = true, Message = "SSO handoff claimed.", HandoffPayload = payload };
        }

        if (request.Command == ServiceCommand.AuthenticateForLogon)
        {
            if (!callerIsPrivileged)
            {
                return new ServiceResponse
                {
                    Success = false,
                    Message = "AuthenticateForLogon is restricted to SYSTEM / Administrators."
                };
            }

            return await HandleAuthenticateForLogonAsync(request.LockscreenAuth, cancellationToken).ConfigureAwait(false);
        }

        await _syncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            try
            {
                switch (request.Command)
                {
                    case ServiceCommand.Ping:
                        return new ServiceResponse
                        {
                            Success = true,
                            Message = "MultiAdAuth.Service is running.",
                            Status = SnapshotStatus()
                        };

                    case ServiceCommand.GetStatus:
                        return new ServiceResponse
                        {
                            Success = true,
                            Message = "OK",
                            Status = SnapshotStatus()
                        };

                    case ServiceCommand.SyncAll:
                    {
                        var effectiveRealms = callerIsPrivileged
                            ? request.Realms
                            : request.Realms.Select(r => new RealmSystemConfig
                            {
                                ProfileId = r.ProfileId,
                                Realm = r.Realm,
                                DnsDomain = r.DnsDomain,
                                HostPatterns = r.HostPatterns,
                                KdcAddresses = r.KdcAddresses,
                                KdcProxyUrl = r.KdcProxyUrl,
                                DnsServers = r.DnsServers,
                                EnableBrowserAllowlist = r.EnableBrowserAllowlist,
                                EnableNrpt = r.EnableNrpt,
                                EnableZoneMap = r.EnableZoneMap,
                                EnableWinRmTrustedHosts = r.EnableWinRmTrustedHosts,
                                EnableCredSspDelegation = false,
                                Enabled = r.Enabled
                            }).ToList();

                        var response = ApplyRealmSyncLocked(effectiveRealms);
                        _lockscreen.SyncConfiguredDomains(effectiveRealms);
                        return response;
                    }

                    case ServiceCommand.SetLockscreenDomains:
                        if (!callerIsPrivileged)
                        {
                            return new ServiceResponse
                            {
                                Success = false,
                                Message = "SetLockscreenDomains is restricted to SYSTEM / Administrators."
                            };
                        }

                        _lockscreen.SetLockscreenDomains(request.LockscreenDomains ?? []);
                        return new ServiceResponse
                        {
                            Success = true,
                            Message = $"Updated {request.LockscreenDomains?.Count ?? 0} Lockscreen domain(s).",
                            Status = SnapshotStatus()
                        };

                    case ServiceCommand.RemoveRealm:
                        if (!callerIsPrivileged)
                        {
                            return new ServiceResponse
                            {
                                Success = false,
                                Message = "RemoveRealm is restricted to SYSTEM / Administrators."
                            };
                        }

                        if (string.IsNullOrWhiteSpace(request.RealmToRemove))
                        {
                            return new ServiceResponse
                            {
                                Success = false,
                                Message = "RealmToRemove must be specified."
                            };
                        }

                        _kerberos.RemoveRealm(request.RealmToRemove);
                        _latestStatus.ManagedRealms.RemoveAll(r =>
                            r.Equals(request.RealmToRemove, StringComparison.OrdinalIgnoreCase));
                        _latestStatus.LastSyncedAtUtc = DateTimeOffset.UtcNow;

                        return new ServiceResponse
                        {
                            Success = true,
                            Message = $"Removed realm '{request.RealmToRemove}'.",
                            Status = SnapshotStatus()
                        };

                    case ServiceCommand.ClearAllManaged:
                        if (!callerIsPrivileged)
                        {
                            return new ServiceResponse
                            {
                                Success = false,
                                Message = "ClearAllManaged is restricted to SYSTEM / Administrators."
                            };
                        }

                        _kerberos.ClearAllManaged();
                        _browser.ClearAllManaged();
                        _nrpt.ClearAllManaged();
                        _workgroup.ClearAllManaged();
                        _lockscreen.ClearAllManaged();
                        _latestStatus = new ServiceStatusInfo
                        {
                            IsElevated = IsProcessElevated(),
                            LastSyncedAtUtc = DateTimeOffset.UtcNow
                        };
                        return new ServiceResponse
                        {
                            Success = true,
                            Message = "Cleared all MultiAdAuth-managed system policies.",
                            Status = SnapshotStatus()
                        };

                    default:
                        return new ServiceResponse
                        {
                            Success = false,
                            Message = $"Unsupported command: {request.Command}"
                        };
                }
            }
            catch (UnauthorizedAccessException ex)
            {
                return new ServiceResponse
                {
                    Success = false,
                    Message = "Access denied writing HKLM policies. Ensure MultiAdAuth.Service runs as LocalSystem/Administrator.",
                    ErrorDetail = ex.Message
                };
            }
            catch (Exception ex)
            {
                return new ServiceResponse
                {
                    Success = false,
                    Message = $"Service error: {ex.Message}",
                    ErrorDetail = ex.Message
                };
            }
        }
        finally
        {
            _syncGate.Release();
        }
    }

    private async Task<ServiceResponse> HandleAuthenticateForLogonAsync(
        LockscreenAuthRequest? authReq,
        CancellationToken cancellationToken)
    {
        if (authReq is null)
            return new ServiceResponse { Success = false, Message = "Missing LockscreenAuth payload." };

        var auth = await _authenticator.AuthenticateAsync(
            authReq.Domain,
            authReq.Username,
            authReq.Password,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (!auth.Success)
            return new ServiceResponse { Success = false, Message = auth.Message };

        try
        {
            var local = _provisioner.ResolveOrProvisionAccount(
                auth.VerifiedUpn,
                auth.VerifiedSamAccount,
                auth.VerifiedRealm);

            var adProfile = new AdProfile
            {
                DisplayName = auth.VerifiedRealm,
                Upn = auth.VerifiedUpn,
                Realm = auth.VerifiedRealm,
                DnsDomain = auth.DnsDomain,
                HostPatterns = [$"*.{auth.DnsDomain}", auth.DnsDomain],
                KdcAddresses = auth.DiscoveredKdcs,
                EnableKerberosInjection = true,
                EnableCredentialManagerSync = true,
                EnableBrowserAllowlist = true,
                EnableZoneMap = true,
                EnableWinRmTrustedHosts = true
            };

            // Ensure realm routing is ready in HKLM immediately upon desktop start
            await _syncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _lockscreen.SyncConfiguredDomains([
                    new RealmSystemConfig
                    {
                        ProfileId = adProfile.Id,
                        Realm = adProfile.Realm,
                        DnsDomain = adProfile.DnsDomain,
                        HostPatterns = adProfile.HostPatterns,
                        KdcAddresses = adProfile.KdcAddresses,
                        Enabled = true
                    }
                ]);
            }
            finally
            {
                _syncGate.Release();
            }

            _handoffStore.Store(local.LocalUsername, adProfile, authReq.Password, localUserSid: local.LocalUserSid);

            return new ServiceResponse
            {
                Success = true,
                Message = auth.Message,
                LockscreenAuthResult = new LockscreenAuthResult
                {
                    LocalDomain = local.LocalDomain,
                    LocalUsername = local.LocalUsername,
                    LocalPassword = local.LocalPassword,
                    LocalUserSid = local.LocalUserSid,
                    VerifiedUpn = auth.VerifiedUpn,
                    VerifiedRealm = auth.VerifiedRealm
                }
            };
        }
        catch (Exception ex)
        {
            return new ServiceResponse
            {
                Success = false,
                Message = $"Lokales Konto konnte nicht bereitgestellt werden: {ex.Message}",
                ErrorDetail = ex.Message
            };
        }
    }

    private ServiceResponse ApplyRealmSyncLocked(IReadOnlyList<RealmSystemConfig> realms)
    {
        var nrptRules = _nrpt.SyncNrptRules(realms);
        var (managedRealms, managedMappings) = _kerberos.SyncRealms(realms);
        var browserAllowlist = _browser.SyncAllowlist(realms);
        var (zoneDomains, winRmHosts) = _workgroup.SyncWorkgroupProtocols(realms);

        _latestStatus = new ServiceStatusInfo
        {
            IsElevated = IsProcessElevated(),
            ManagedRealms = managedRealms,
            ManagedHostMappings = managedMappings,
            ManagedBrowserAllowlistEntries = browserAllowlist.ToList(),
            ManagedNrptRules = nrptRules.ToList(),
            ManagedZoneMapDomains = zoneDomains,
            ManagedWinRmTrustedHosts = winRmHosts,
            LastSyncedAtUtc = DateTimeOffset.UtcNow
        };

        return new ServiceResponse
        {
            Success = true,
            Message = $"Synced {managedRealms.Count} realm(s), {managedMappings.Count} SPN mapping(s), {browserAllowlist.Count} browser allowlist pattern(s), {nrptRules.Count} NRPT rule(s), {zoneDomains.Count} ZoneMap domain(s), {winRmHosts.Count} WinRM TrustedHost(s).",
            Status = SnapshotStatus()
        };
    }

    private ServiceStatusInfo SnapshotStatus() => new()
    {
        ServiceVersion = _latestStatus.ServiceVersion,
        IsElevated = _latestStatus.IsElevated,
        ManagedRealms = [.. _latestStatus.ManagedRealms],
        ManagedHostMappings = [.. _latestStatus.ManagedHostMappings],
        ManagedBrowserAllowlistEntries = [.. _latestStatus.ManagedBrowserAllowlistEntries],
        ManagedNrptRules = [.. _latestStatus.ManagedNrptRules],
        ManagedZoneMapDomains = [.. _latestStatus.ManagedZoneMapDomains],
        ManagedWinRmTrustedHosts = [.. _latestStatus.ManagedWinRmTrustedHosts],
        LastSyncedAtUtc = _latestStatus.LastSyncedAtUtc
    };

    public static bool IsProcessElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }
}
