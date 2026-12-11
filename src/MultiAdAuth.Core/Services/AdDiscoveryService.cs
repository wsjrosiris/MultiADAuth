using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Native;

namespace MultiAdAuth.Core.Services;

public sealed record DnsSrvRecord(string TargetHost, ushort Port, ushort Priority, ushort Weight);

public interface IDnsSrvResolver
{
    Task<IReadOnlyList<DnsSrvRecord>> ResolveSrvAsync(string srvName, CancellationToken cancellationToken = default);
}

public interface ITcpProbe
{
    Task<bool> IsReachableAsync(string host, int port, TimeSpan timeout, CancellationToken cancellationToken = default);
}

public sealed class WindowsDnsSrvResolver : IDnsSrvResolver
{
    public static bool FlushDnsCache() => DnsInterop.DnsFlushResolverCache();
    public Task<IReadOnlyList<DnsSrvRecord>> ResolveSrvAsync(string srvName, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return Task.Run<IReadOnlyList<DnsSrvRecord>>(() =>
        {
            var results = new List<DnsSrvRecord>();
            var status = DnsInterop.DnsQuery(
                srvName,
                DnsInterop.DnsTypeSrv,
                DnsInterop.DnsQueryStandard,
                IntPtr.Zero,
                out var pRecordList,
                IntPtr.Zero);

            if (status != 0 || pRecordList == IntPtr.Zero)
                return results;

            try
            {
                var headerSize = Marshal.SizeOf<DnsInterop.DNS_RECORDW_HEADER>();
                var srvDataSize = Marshal.SizeOf<DnsInterop.DNS_SRV_DATAW>();
                var current = pRecordList;
                while (current != IntPtr.Zero)
                {
                    var header = Marshal.PtrToStructure<DnsInterop.DNS_RECORDW_HEADER>(current);
                    if (header.wType == DnsInterop.DnsTypeSrv && header.wDataLength >= srvDataSize)
                    {
                        var srv = Marshal.PtrToStructure<DnsInterop.DNS_SRV_DATAW>(IntPtr.Add(current, headerSize));
                        var host = srv.pNameTarget != IntPtr.Zero
                            ? (Marshal.PtrToStringUni(srv.pNameTarget) ?? string.Empty).TrimEnd('.')
                            : string.Empty;

                        if (!string.IsNullOrEmpty(host))
                        {
                            results.Add(new DnsSrvRecord(host, srv.wPort, srv.wPriority, srv.wWeight));
                        }
                    }
                    current = header.pNext;
                }
            }
            finally
            {
                DnsInterop.DnsRecordListFree(pRecordList, DnsInterop.DnsFreeRecordList);
            }

            return results.OrderBy(r => r.Priority).ThenByDescending(r => r.Weight).ToList();
        }, cancellationToken);
    }
}

public sealed class TcpSocketProbe : ITcpProbe
{
    public async Task<bool> IsReachableAsync(string host, int port, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var client = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        try
        {
            await client.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            return client.Connected;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }
}

/// <summary>
/// Discovers Active Directory topology (Kerberos Realm, KDC endpoints, LDAP DCs) from a UPN or resource FQDN.
/// </summary>
public sealed class AdDiscoveryService
{
    private readonly IDnsSrvResolver _dnsResolver;
    private readonly ITcpProbe _tcpProbe;

    public AdDiscoveryService(IDnsSrvResolver? dnsResolver = null, ITcpProbe? tcpProbe = null)
    {
        _dnsResolver = dnsResolver ?? new WindowsDnsSrvResolver();
        _tcpProbe = tcpProbe ?? new TcpSocketProbe();
    }

    public async Task<AdDiscoveryResult> DiscoverAsync(string upnOrResource, CancellationToken cancellationToken = default)
    {
        var diagnostics = new List<string>();
        var extractedHost = RoutingMatcher.ExtractTargetHost(upnOrResource);
        if (string.IsNullOrWhiteSpace(extractedHost))
        {
            diagnostics.Add("Could not extract a domain or hostname from input.");
            return new AdDiscoveryResult
            {
                QueryInput = upnOrResource,
                Diagnostics = diagnostics
            };
        }

        var candidates = BuildDomainCandidates(extractedHost);
        foreach (var candidate in candidates)
        {
            var kerbSrv = $"_kerberos._tcp.{candidate}";
            var kerbRecords = await _dnsResolver.ResolveSrvAsync(kerbSrv, cancellationToken).ConfigureAwait(false);

            if (kerbRecords.Count == 0)
            {
                var msDcsKerbSrv = $"_kerberos._tcp.dc._msdcs.{candidate}";
                kerbRecords = await _dnsResolver.ResolveSrvAsync(msDcsKerbSrv, cancellationToken).ConfigureAwait(false);
                if (kerbRecords.Count > 0)
                    diagnostics.Add($"Resolved KDCs via {msDcsKerbSrv}.");
            }
            else
            {
                diagnostics.Add($"Resolved KDCs via {kerbSrv}.");
            }

            var ldapSrv = $"_ldap._tcp.dc._msdcs.{candidate}";
            var ldapRecords = await _dnsResolver.ResolveSrvAsync(ldapSrv, cancellationToken).ConfigureAwait(false);
            if (ldapRecords.Count > 0)
                diagnostics.Add($"Resolved AD DCs via {ldapSrv}.");

            if (kerbRecords.Count > 0 || ldapRecords.Count > 0)
            {
                var kdcEndpoints = await ProbeEndpointsAsync(kerbRecords, 88, cancellationToken).ConfigureAwait(false);
                var ldapEndpoints = await ProbeEndpointsAsync(ldapRecords, 389, cancellationToken).ConfigureAwait(false);

                return new AdDiscoveryResult
                {
                    QueryInput = upnOrResource,
                    CandidateDomain = candidate,
                    Realm = candidate.ToUpperInvariant(),
                    KdcEndpoints = kdcEndpoints,
                    LdapEndpoints = ldapEndpoints,
                    SuggestedHostPatterns = [$"*.{candidate}", candidate],
                    Diagnostics = diagnostics
                };
            }
        }

        var fallbackDomain = candidates.FirstOrDefault() ?? extractedHost;
        diagnostics.Add($"No Kerberos/LDAP SRV records found for '{extractedHost}' (tried: {string.Join(", ", candidates)}).");

        return new AdDiscoveryResult
        {
            QueryInput = upnOrResource,
            CandidateDomain = fallbackDomain,
            Realm = fallbackDomain.ToUpperInvariant(),
            SuggestedHostPatterns = [$"*.{fallbackDomain}", fallbackDomain],
            Diagnostics = diagnostics
        };
    }

    public static IReadOnlyList<string> BuildDomainCandidates(string hostOrDomain)
    {
        var clean = hostOrDomain.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(clean) || IPAddress.TryParse(clean, out _))
            return [];

        var labels = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length <= 1)
            return [clean];

        var candidates = new List<string>();
        // Walk down to at least 2 labels (e.g., server.sales.corp-b.local -> server.sales.corp-b.local, sales.corp-b.local, corp-b.local)
        for (int i = 0; i <= labels.Length - 2; i++)
        {
            candidates.Add(string.Join('.', labels[i..]));
        }

        return candidates;
    }

    private async Task<List<SrvEndpoint>> ProbeEndpointsAsync(
        IReadOnlyList<DnsSrvRecord> records,
        ushort defaultPort,
        CancellationToken cancellationToken)
    {
        var probeTimeout = TimeSpan.FromMilliseconds(1500);
        var tasks = records.Take(6).Select(async r =>
        {
            var port = r.Port == 0 ? defaultPort : r.Port;
            var reachable = await _tcpProbe.IsReachableAsync(r.TargetHost, port, probeTimeout, cancellationToken)
                .ConfigureAwait(false);
            return new SrvEndpoint(r.TargetHost, port, r.Priority, r.Weight, reachable);
        });

        var probed = await Task.WhenAll(tasks).ConfigureAwait(false);
        return probed.ToList();
    }
}
