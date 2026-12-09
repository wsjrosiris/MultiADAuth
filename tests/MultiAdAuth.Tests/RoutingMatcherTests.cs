using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Tests;

public sealed class RoutingMatcherTests
{
    [Theory]
    [InlineData("https://portal.corp-b.local:8443/home", "portal.corp-b.local")]
    [InlineData(@"\\files01.corp-b.local\share\finance", "files01.corp-b.local")]
    [InlineData("HTTP/intranet.corp-b.local", "intranet.corp-b.local")]
    [InlineData("MSSQLSvc/sql01.corp-b.local:1433", "sql01.corp-b.local")]
    [InlineData("max@corp-b.local", "corp-b.local")]
    [InlineData("dc01.corp-b.local.", "dc01.corp-b.local")]
    public void ExtractTargetHost_HandlesAllResourceFormats(string input, string expectedHost)
    {
        var actual = RoutingMatcher.ExtractTargetHost(input);
        Assert.Equal(expectedHost, actual);
    }

    [Fact]
    public void ResolveBestMatch_PrefersExactAndMoreSpecificWildcards()
    {
        var generalB = new AdProfile
        {
            DisplayName = "Corp B General",
            Upn = "user@corp-b.local",
            Realm = "CORP-B.LOCAL",
            DnsDomain = "corp-b.local",
            HostPatterns = ["*.corp-b.local"]
        };

        var adminSub = new AdProfile
        {
            DisplayName = "Corp B Admin Subdomain",
            Upn = "admin@adm.corp-b.local",
            Realm = "ADM.CORP-B.LOCAL",
            DnsDomain = "adm.corp-b.local",
            HostPatterns = ["*.adm.corp-b.local"]
        };

        var exactHost = new AdProfile
        {
            DisplayName = "Special Partner App",
            Upn = "partner@corp-c.de",
            Realm = "CORP-C.DE",
            DnsDomain = "corp-c.de",
            HostPatterns = ["vip.adm.corp-b.local", "*.corp-c.de"]
        };

        var profiles = new[] { generalB, adminSub, exactHost };

        var matchGeneral = RoutingMatcher.ResolveBestMatch(@"\\files.corp-b.local\data", profiles);
        Assert.NotNull(matchGeneral);
        Assert.Equal("user@corp-b.local", matchGeneral.Profile.Upn);

        var matchSub = RoutingMatcher.ResolveBestMatch("https://srv01.adm.corp-b.local/api", profiles);
        Assert.NotNull(matchSub);
        Assert.Equal("admin@adm.corp-b.local", matchSub.Profile.Upn);

        var matchExact = RoutingMatcher.ResolveBestMatch("https://vip.adm.corp-b.local", profiles);
        Assert.NotNull(matchExact);
        Assert.Equal("partner@corp-c.de", matchExact.Profile.Upn);
    }

    [Fact]
    public void ResolveBestMatch_IgnoresDisabledProfiles()
    {
        var disabled = new AdProfile
        {
            Upn = "user@corp-b.local",
            Realm = "CORP-B.LOCAL",
            DnsDomain = "corp-b.local",
            HostPatterns = ["*.corp-b.local"],
            Enabled = false
        };

        var match = RoutingMatcher.ResolveBestMatch("https://app.corp-b.local", [disabled]);
        Assert.Null(match);
    }

    [Fact]
    public void ToKerberosSpnMappings_NormalizesWildcardsToLeadingDot()
    {
        var mappings = RoutingMatcher.ToKerberosSpnMappings(["*.corp-b.local", "app.partner.de"], "corp-b.local");
        Assert.Contains(".corp-b.local", mappings);
        Assert.Contains("corp-b.local", mappings);
        Assert.Contains("app.partner.de", mappings);
    }
}
