using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Core.Services;

public sealed record RouteMatchResult(
    AdProfile Profile,
    string ExtractedTargetHost,
    string MatchedPattern,
    int SpecificityScore);

/// <summary>
/// Resolves target resources (FQDN, URL, UNC path, SPN, or UPN) to the best matching AdProfile.
/// </summary>
public static class RoutingMatcher
{
    public static string ExtractTargetHost(string resource)
    {
        if (string.IsNullOrWhiteSpace(resource))
            return string.Empty;

        var trimmed = resource.Trim();

        // UNC path: \\server.domain.local\share\...
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var withoutPrefix = trimmed[2..];
            var slashIdx = withoutPrefix.IndexOfAny(['\\', '/']);
            var hostPart = slashIdx >= 0 ? withoutPrefix[..slashIdx] : withoutPrefix;
            return StripPort(hostPart).ToLowerInvariant();
        }

        // URI: https://app.domain.local:8443/path
        if (trimmed.Contains("://", StringComparison.Ordinal) &&
            Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
            !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.TrimEnd('.').ToLowerInvariant();
        }

        // Down-level logon name: DOMAIN\user
        var firstBackslash = trimmed.IndexOf('\\');
        if (firstBackslash > 0 && firstBackslash < trimmed.Length - 1 && !trimmed.Contains('/'))
        {
            return StripPort(trimmed[..firstBackslash]).TrimEnd('.').ToLowerInvariant();
        }

        // UPN: user@domain.local
        var atIdx = trimmed.IndexOf('@');
        if (atIdx > 0 && atIdx < trimmed.Length - 1 && !trimmed.Contains('/'))
        {
            return trimmed[(atIdx + 1)..].TrimEnd('.').ToLowerInvariant();
        }

        // SPN: service/host.domain.local[:port][/serviceName][@REALM]
        var slashIndex = trimmed.IndexOf('/');
        if (slashIndex > 0 && slashIndex < trimmed.Length - 1)
        {
            var afterService = trimmed[(slashIndex + 1)..];
            var nextSlash = afterService.IndexOf('/');
            var hostPort = nextSlash >= 0 ? afterService[..nextSlash] : afterService;
            var realmIdx = hostPort.IndexOf('@');
            if (realmIdx >= 0)
                hostPort = hostPort[..realmIdx];
            return StripPort(hostPort).TrimEnd('.').ToLowerInvariant();
        }

        // Plain host or host:port
        return StripPort(trimmed).TrimEnd('.').ToLowerInvariant();
    }

    public static RouteMatchResult? ResolveBestMatch(string resource, IEnumerable<AdProfile> profiles)
    {
        var targetHost = ExtractTargetHost(resource);
        if (string.IsNullOrEmpty(targetHost))
            return null;

        RouteMatchResult? best = null;

        foreach (var profile in profiles)
        {
            if (!profile.Enabled)
                continue;

            foreach (var rawPattern in profile.HostPatterns)
            {
                var score = ScorePatternMatch(targetHost, rawPattern);
                if (score > 0 && (best is null || score > best.SpecificityScore))
                {
                    best = new RouteMatchResult(profile, targetHost, rawPattern, score);
                }
            }

            if (!string.IsNullOrWhiteSpace(profile.DnsDomain))
            {
                var domainPattern = profile.DnsDomain.Trim().ToLowerInvariant();
                var domainScore = ScoreDomainFallback(targetHost, domainPattern);
                if (domainScore > 0 && (best is null || domainScore > best.SpecificityScore))
                {
                    best = new RouteMatchResult(profile, targetHost, domainPattern, domainScore);
                }
            }
        }

        return best;
    }

    public static int ScorePatternMatch(string targetHost, string rawPattern)
    {
        if (string.IsNullOrWhiteSpace(targetHost) || string.IsNullOrWhiteSpace(rawPattern))
            return 0;

        var host = targetHost.Trim().TrimEnd('.').ToLowerInvariant();
        var pattern = rawPattern.Trim().TrimEnd('.').ToLowerInvariant();

        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            var suffix = pattern[2..];
            if (string.IsNullOrEmpty(suffix))
                return 0;

            if (host.Equals(suffix, StringComparison.Ordinal) ||
                host.EndsWith("." + suffix, StringComparison.Ordinal))
            {
                return 5000 + suffix.Length;
            }

            return 0;
        }

        if (pattern.StartsWith(".", StringComparison.Ordinal))
        {
            var suffix = pattern[1..];
            if (string.IsNullOrEmpty(suffix))
                return 0;

            if (host.Equals(suffix, StringComparison.Ordinal) ||
                host.EndsWith("." + suffix, StringComparison.Ordinal))
            {
                return 5000 + suffix.Length;
            }

            return 0;
        }

        if (host.Equals(pattern, StringComparison.Ordinal))
        {
            return 10000 + pattern.Length;
        }

        return 0;
    }

    private static int ScoreDomainFallback(string targetHost, string dnsDomain)
    {
        if (targetHost.Equals(dnsDomain, StringComparison.Ordinal) ||
            targetHost.EndsWith("." + dnsDomain, StringComparison.Ordinal))
        {
            return 1000 + dnsDomain.Length;
        }

        return 0;
    }

    /// <summary>
    /// Converts user-friendly patterns (e.g. "*.corp-b.local") to Windows Kerberos HostToRealm SpnMappings (".corp-b.local").
    /// </summary>
    public static IReadOnlyList<string> ToKerberosSpnMappings(IEnumerable<string> patterns, string? dnsDomain = null)
    {
        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in patterns)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            var p = raw.Trim().TrimEnd('.').ToLowerInvariant();
            if (string.IsNullOrEmpty(p) || p == "*")
                continue;

            if (p.StartsWith("*.", StringComparison.Ordinal))
            {
                var suffix = p[2..];
                if (!string.IsNullOrEmpty(suffix) && !suffix.Contains('*'))
                {
                    results.Add("." + suffix);
                    results.Add(suffix);
                }
            }
            else if (p.StartsWith(".", StringComparison.Ordinal))
            {
                var suffix = p[1..];
                if (!string.IsNullOrEmpty(suffix) && !suffix.Contains('*'))
                {
                    results.Add(p);
                    results.Add(suffix);
                }
            }
            else if (!p.Contains('*'))
            {
                results.Add(p);
            }
        }

        if (!string.IsNullOrWhiteSpace(dnsDomain))
        {
            var d = dnsDomain.Trim().TrimEnd('.').ToLowerInvariant();
            results.Add("." + d);
            results.Add(d);
        }

        return results.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string StripPort(string hostPort)
    {
        if (string.IsNullOrEmpty(hostPort))
            return string.Empty;

        // IPv6 [::1]:port
        if (hostPort.StartsWith('['))
        {
            var closeIdx = hostPort.IndexOf(']');
            if (closeIdx > 0)
                return hostPort[1..closeIdx];
        }

        var firstColon = hostPort.IndexOf(':');
        if (firstColon <= 0)
            return hostPort;

        // Preserve unbracketed IPv6 addresses (more than one colon)
        if (hostPort.IndexOf(':', firstColon + 1) >= 0)
            return hostPort;

        return hostPort[..firstColon];
    }
}
