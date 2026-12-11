using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;
using MultiAdAuth.Service.Services;

namespace MultiAdAuth.Tests;

public sealed class LockscreenAuthTests
{
    private sealed class FakeAdAuthenticator : IAdAuthenticator
    {
        private readonly bool _succeed;

        public FakeAdAuthenticator(bool succeed = true) => _succeed = succeed;

        public Task<AdAuthVerificationResult> AuthenticateAsync(
            string domain,
            string username,
            string password,
            IReadOnlyList<string>? configuredKdcs = null,
            CancellationToken cancellationToken = default)
        {
            if (!_succeed)
            {
                return Task.FromResult(new AdAuthVerificationResult(
                    false, string.Empty, string.Empty, string.Empty, string.Empty, [], "Invalid credentials"));
            }

            var (user, dom) = AdProfile.ParseIdentity(username, domain);
            return Task.FromResult(new AdAuthVerificationResult(
                true,
                $"{user}@{dom.ToLowerInvariant()}",
                user,
                dom.ToUpperInvariant(),
                dom.ToLowerInvariant(),
                [$"dc01.{dom.ToLowerInvariant()}"],
                "AD-Anmeldung erfolgreich."));
        }
    }

    private sealed class FakeLocalProvisioner : ILocalAccountProvisioner
    {
        public ProvisionedLocalAccount ResolveOrProvisionAccount(string upn, string samAccount, string realm)
        {
            var localUser = WindowsLocalAccountProvisioner.BuildDeterministicShadowUsername(samAccount, realm);
            return new ProvisionedLocalAccount(".", localUser, "ShadowP@ssw0rd!", "S-1-5-21-1-2-3-1001");
        }
    }

    [Fact]
    public void BuildDeterministicShadowUsername_IsValidSamLengthAndDomainDistinct()
    {
        var userB = WindowsLocalAccountProvisioner.BuildDeterministicShadowUsername("very.long.username.maximilian", "CORP-B.LOCAL");
        var userC = WindowsLocalAccountProvisioner.BuildDeterministicShadowUsername("very.long.username.maximilian", "CORP-C.DE");

        Assert.True(userB.Length <= 20);
        Assert.True(userC.Length <= 20);
        Assert.StartsWith("ma_", userB);
        Assert.NotEqual(userB, userC);
    }

    [Fact]
    public void LogonHandoffStore_IsSingleClaimAndUserScoped()
    {
        var store = new LogonHandoffStore();
        var profile = new AdProfile { Upn = "max@corp-b.local", Realm = "CORP-B.LOCAL", DnsDomain = "corp-b.local" };

        store.Store("ma_max_123456", profile, "Secret123!");

        // Wrong user cannot claim
        Assert.Null(store.Claim(@"WORKSTATION\otheruser"));

        // Matching user (with machine prefix) can claim exactly once
        var claimed = store.Claim(@"WORKSTATION\ma_max_123456");
        Assert.NotNull(claimed);
        Assert.Equal("max@corp-b.local", claimed.Profile.Upn);
        Assert.Equal("Secret123!", claimed.AdPassword);

        // Second claim fails
        Assert.Null(store.Claim(@"WORKSTATION\ma_max_123456"));
    }

    [Fact]
    public async Task AuthenticateForLogon_RequiresPrivilegedCallerAndProducesHandoff()
    {
        var reg = new ServiceConfiguratorsTests.InMemoryRegistryStore();
        var orchestrator = new SystemPolicyOrchestrator(
            new KerberosRegistryConfigurator(reg),
            new BrowserPolicyConfigurator(reg),
            new NrptConfigurator(reg, () => { }),
            new WorkgroupProtocolConfigurator(reg),
            new LockscreenRegistryConfigurator(reg),
            new FakeAdAuthenticator(succeed: true),
            new FakeLocalProvisioner(),
            new LogonHandoffStore());

        var authReq = new ServiceRequest
        {
            Command = ServiceCommand.AuthenticateForLogon,
            LockscreenAuth = new LockscreenAuthRequest
            {
                Domain = "corp-b.local",
                Username = "max",
                Password = "AdPassword!"
            }
        };

        // Unprivileged caller rejected
        var denied = await orchestrator.HandleRequestAsync(authReq, @"WORKSTATION\normaluser", callerIsPrivileged: false);
        Assert.False(denied.Success);

        // Privileged caller (SYSTEM / LogonUI) succeeds
        var ok = await orchestrator.HandleRequestAsync(authReq, @"NT AUTHORITY\SYSTEM", callerIsPrivileged: true);
        Assert.True(ok.Success);
        Assert.NotNull(ok.LockscreenAuthResult);
        Assert.Equal("max@corp-b.local", ok.LockscreenAuthResult.VerifiedUpn);

        // Shadow user claims SSO handoff after desktop logon (matching SID)
        var claim = await orchestrator.HandleRequestAsync(
            new ServiceRequest { Command = ServiceCommand.ClaimLogonHandoff },
            $@"WORKSTATION\{ok.LockscreenAuthResult.LocalUsername}",
            callerIsPrivileged: false,
            callerSid: ok.LockscreenAuthResult.LocalUserSid);

        Assert.True(claim.Success);
        Assert.NotNull(claim.HandoffPayload);
        Assert.Equal("AdPassword!", claim.HandoffPayload.AdPassword);
        Assert.Equal("CORP-B.LOCAL", claim.HandoffPayload.Profile.Realm);
    }

    [Fact]
    public void LogonHandoffStore_SidScopedPreventsCrossAccountClaim()
    {
        var store = new LogonHandoffStore();
        var profile = new AdProfile { Upn = "alice@corp-b.local", Realm = "CORP-B.LOCAL", DnsDomain = "corp-b.local" };

        store.Store("alice", profile, "SecretAdPw!", localUserSid: "S-1-5-21-100-200-1001");

        // Another account with same SAM username but different SID cannot claim
        Assert.Null(store.Claim(@"OTHERDOM\alice", callerSid: "S-1-5-21-100-200-1002"));

        // Exact matching SID succeeds once
        var claimed = store.Claim(@"WORKSTATION\alice", callerSid: "S-1-5-21-100-200-1001");
        Assert.NotNull(claimed);
        Assert.Equal("SecretAdPw!", claimed.AdPassword);
        Assert.Null(store.Claim(@"WORKSTATION\alice", callerSid: "S-1-5-21-100-200-1001"));
    }

    [Fact]
    public async Task PrivilegedCommands_AndFailedAuth_AreEnforced()
    {
        var reg = new ServiceConfiguratorsTests.InMemoryRegistryStore();
        var handoff = new LogonHandoffStore();
        var orchestrator = new SystemPolicyOrchestrator(
            new KerberosRegistryConfigurator(reg),
            new BrowserPolicyConfigurator(reg),
            new NrptConfigurator(reg, () => { }),
            new WorkgroupProtocolConfigurator(reg),
            new LockscreenRegistryConfigurator(reg),
            new FakeAdAuthenticator(succeed: false),
            new FakeLocalProvisioner(),
            handoff);

        var setDomDenied = await orchestrator.HandleRequestAsync(
            new ServiceRequest { Command = ServiceCommand.SetLockscreenDomains, LockscreenDomains = ["corp-b.local"] },
            callerIdentity: @"WORKSTATION\normaluser",
            callerIsPrivileged: false);
        Assert.False(setDomDenied.Success);

        var removeDenied = await orchestrator.HandleRequestAsync(
            new ServiceRequest { Command = ServiceCommand.RemoveRealm, RealmToRemove = "CORP-B.LOCAL" },
            callerIdentity: @"WORKSTATION\normaluser",
            callerIsPrivileged: false);
        Assert.False(removeDenied.Success);

        var failedAuth = await orchestrator.HandleRequestAsync(
            new ServiceRequest
            {
                Command = ServiceCommand.AuthenticateForLogon,
                LockscreenAuth = new LockscreenAuthRequest { Domain = "corp-b.local", Username = "max", Password = "Wrong" }
            },
            callerIdentity: @"NT AUTHORITY\SYSTEM",
            callerIsPrivileged: true);
        Assert.False(failedAuth.Success);
        Assert.Null(handoff.Claim("ma_max_anything"));
    }

    [Fact]
    public async Task LdapAdAuthenticator_BlocksMismatchedOrUnlistedDomains()
    {
        var reg = new ServiceConfiguratorsTests.InMemoryRegistryStore();
        reg.SetString(@"SOFTWARE\MultiAdAuth\Lockscreen", "Language", "en");
        reg.SetMultiString(@"SOFTWARE\MultiAdAuth\Lockscreen", "Domains", ["corp-b.local"]);
        var authenticator = new LdapAdAuthenticator(new AdDiscoveryService(), reg);

        var mismatch = await authenticator.AuthenticateAsync("corp-b.local", "attacker@evil.example", "pw");
        Assert.False(mismatch.Success);
        Assert.Contains("does not match", mismatch.Message, StringComparison.OrdinalIgnoreCase);

        var unlisted = await authenticator.AuthenticateAsync("evil.example", "attacker", "pw");
        Assert.False(unlisted.Success);
        Assert.Contains("not allowed", unlisted.Message, StringComparison.OrdinalIgnoreCase);
    }
}
