using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Tests;

public sealed class AdDiscoveryServiceTests
{
    private sealed class FakeDnsResolver : IDnsSrvResolver
    {
        private readonly Dictionary<string, IReadOnlyList<DnsSrvRecord>> _records;

        public FakeDnsResolver(Dictionary<string, IReadOnlyList<DnsSrvRecord>> records)
            => _records = new Dictionary<string, IReadOnlyList<DnsSrvRecord>>(records, StringComparer.OrdinalIgnoreCase);

        public Task<IReadOnlyList<DnsSrvRecord>> ResolveSrvAsync(string srvName, CancellationToken cancellationToken = default)
            => Task.FromResult(_records.TryGetValue(srvName, out var list) ? list : []);
    }

    private sealed class FakeTcpProbe : ITcpProbe
    {
        private readonly HashSet<string> _reachableHosts;

        public FakeTcpProbe(params string[] reachableHosts)
            => _reachableHosts = new HashSet<string>(reachableHosts, StringComparer.OrdinalIgnoreCase);

        public Task<bool> IsReachableAsync(string host, int port, TimeSpan timeout, CancellationToken cancellationToken = default)
            => Task.FromResult(_reachableHosts.Contains(host));
    }

    [Fact]
    public async Task DiscoverAsync_WalksParentDomainsAndProbesKdc()
    {
        var dns = new FakeDnsResolver(new()
        {
            ["_kerberos._tcp.corp-b.local"] = [new DnsSrvRecord("dc01.corp-b.local", 88, 0, 100)],
            ["_ldap._tcp.dc._msdcs.corp-b.local"] = [new DnsSrvRecord("dc01.corp-b.local", 389, 0, 100)]
        });
        var probe = new FakeTcpProbe("dc01.corp-b.local");

        var discovery = new AdDiscoveryService(dns, probe);
        var result = await discovery.DiscoverAsync("https://app.sales.corp-b.local/login");

        Assert.True(result.Success);
        Assert.Equal("corp-b.local", result.CandidateDomain);
        Assert.Equal("CORP-B.LOCAL", result.Realm);
        Assert.True(result.IsAnyKdcReachable);
        Assert.Single(result.KdcEndpoints);
        Assert.Equal("dc01.corp-b.local", result.KdcEndpoints[0].Host);
    }

    [Fact]
    public void LsaKerberosManager_QueryTicketCache_DoesNotThrow()
    {
        var lsa = new LsaKerberosManager();
        var tickets = lsa.QueryTicketCache();
        Assert.NotNull(tickets);
    }
}
