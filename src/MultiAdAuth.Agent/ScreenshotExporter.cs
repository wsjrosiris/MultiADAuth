using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

internal static class ScreenshotExporter
{
    public static int ExportAll(string outputDirectory)
    {
        Directory.CreateDirectory(outputDirectory);
        ThemePalette.Apply(dark: false);

        var p1 = new AdProfile
        {
            Id = Guid.Parse("11111111-1111-1111-1111-111111111111"),
            DisplayName = "Partner B Corporate AD",
            Upn = "max.mustermann@corp-b.local",
            Realm = "CORP-B.LOCAL",
            DnsDomain = "corp-b.local",
            HostPatterns = ["*.corp-b.local", "corp-b.local"],
            KdcAddresses = ["dc01.corp-b.local"],
            DnsServers = ["172.28.0.11"],
            EnableKerberosInjection = true,
            EnableCredentialManagerSync = true,
            EnableBrowserAllowlist = true,
            EnableZoneMap = true,
            EnableWinRmTrustedHosts = true,
            EnableNrpt = true
        };

        var p2 = new AdProfile
        {
            Id = Guid.Parse("22222222-2222-2222-2222-222222222222"),
            DisplayName = "Lab Primary Forest",
            Upn = "erika.musterfrau@ad1.lab",
            Realm = "AD1.LAB",
            DnsDomain = "ad1.lab",
            HostPatterns = ["*.ad1.lab", "ad1.lab"],
            KdcAddresses = ["dc1.ad1.lab"],
            DnsServers = ["172.28.0.10"],
            EnableKerberosInjection = true,
            EnableCredentialManagerSync = true,
            EnableBrowserAllowlist = true,
            EnableZoneMap = true,
            EnableWinRmTrustedHosts = true,
            EnableNrpt = true
        };

        var preview = new AgentPreviewData
        {
            UserName = @"CONTOSO\max.mustermann",
            MachineLabel = "Domain-Joined (corp-a.local)",
            IsWorkgroup = false,
            Profiles = [p1, p2],
            Report = new SyncReport
            {
                SyncedAtUtc = DateTimeOffset.UtcNow,
                ServicePolicySynced = true,
                ServicePolicyMessage = "2 AD realms synchronized (HostToRealm, Browser GPO, NRPT)",
                Profiles =
                [
                    new ProfileSyncResult
                    {
                        ProfileId = p1.Id,
                        Upn = p1.Upn,
                        Realm = p1.Realm,
                        LsaKerberosOk = true,
                        CredManOk = true,
                        CredManEntriesWritten = 3
                    },
                    new ProfileSyncResult
                    {
                        ProfileId = p2.Id,
                        Upn = p2.Upn,
                        Realm = p2.Realm,
                        LsaKerberosOk = true,
                        CredManOk = true,
                        CredManEntriesWritten = 3
                    }
                ]
            },
            Tickets =
            [
                new KerberosTicketInfo
                {
                    ClientName = "max.mustermann",
                    ClientRealm = "CORP-A.LOCAL",
                    ServerName = "krbtgt/CORP-A.LOCAL",
                    ServerRealm = "CORP-A.LOCAL",
                    EndTimeUtc = DateTimeOffset.UtcNow.AddHours(9),
                    KdcCalled = "dc-primary.corp-a.local"
                },
                new KerberosTicketInfo
                {
                    ClientName = "max.mustermann",
                    ClientRealm = "CORP-B.LOCAL",
                    ServerName = "krbtgt/CORP-B.LOCAL",
                    ServerRealm = "CORP-B.LOCAL",
                    EndTimeUtc = DateTimeOffset.UtcNow.AddHours(8).AddMinutes(45),
                    KdcCalled = "dc01.corp-b.local"
                },
                new KerberosTicketInfo
                {
                    ClientName = "max.mustermann",
                    ClientRealm = "CORP-B.LOCAL",
                    ServerName = "HTTP/app.corp-b.local",
                    ServerRealm = "CORP-B.LOCAL",
                    EndTimeUtc = DateTimeOffset.UtcNow.AddHours(8).AddMinutes(45),
                    KdcCalled = "dc01.corp-b.local"
                },
                new KerberosTicketInfo
                {
                    ClientName = "erika.musterfrau",
                    ClientRealm = "AD1.LAB",
                    ServerName = "cifs/files.ad1.lab",
                    ServerRealm = "AD1.LAB",
                    EndTimeUtc = DateTimeOffset.UtcNow.AddHours(9).AddMinutes(10),
                    KdcCalled = "dc1.ad1.lab"
                }
            ],
            LockscreenInstalled = true
        };

        var vault = new DpapiVault();
        var lsa = new LsaKerberosManager();

        // 1. Agent Status EN
        AppLanguage.SetLanguage(AppLanguageKind.English);
        var winEn = new MainWindow(
            vault,
            lsa,
            () => Task.FromResult(preview.Report!),
            id => Task.FromResult<(bool, string, SyncReport?)>((false, string.Empty, preview.Report)),
            () => { },
            _ => { },
            preview.Report,
            preview);
        winEn.SetTestResourceAndEvaluate("https://app.corp-b.local/portal");
        RenderWindowToPng(winEn, Path.Combine(outputDirectory, "agent-status-en.png"));
        winEn.Close();

        // 2. Agent Status DE
        AppLanguage.SetLanguage(AppLanguageKind.German);
        var winDe = new MainWindow(
            vault,
            lsa,
            () => Task.FromResult(preview.Report!),
            id => Task.FromResult<(bool, string, SyncReport?)>((false, string.Empty, preview.Report)),
            () => { },
            _ => { },
            preview.Report,
            preview);
        winDe.SetTestResourceAndEvaluate(@"\\files.corp-b.local\share");
        RenderWindowToPng(winDe, Path.Combine(outputDirectory, "agent-status-de.png"));
        winDe.Close();

        // 3. Add AD Modal DE
        var dlgDe = new AddProfileWindow(workgroupOverride: true);
        dlgDe.PrepopulateSampleDiscovery(
            upn: "max.mustermann@corp-b.local",
            displayName: "Partner B Corporate AD",
            realm: "CORP-B.LOCAL",
            dnsDomain: "corp-b.local",
            patterns: "*.corp-b.local, corp-b.local",
            kdcs: "dc01.corp-b.local",
            dnsServers: "172.28.0.11",
            discoveryMessage: "Gefunden: 1 KDC (dc01.corp-b.local:88), Kerberos/LDAP erreichbar.");
        RenderWindowToPng(dlgDe, Path.Combine(outputDirectory, "agent-add-de.png"));
        dlgDe.Close();

        return 0;
    }

    private static void RenderWindowToPng(Window window, string outputPath)
    {
        window.ShowActivated = false;
        window.Left = -10000;
        window.Top = -10000;
        window.Show();
        window.UpdateLayout();

        var width = (int)Math.Ceiling(window.ActualWidth);
        var height = (int)Math.Ceiling(window.ActualHeight);
        if (width <= 0) width = (int)window.Width;
        if (height <= 0) height = (int)window.Height;

        var rtb = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        rtb.Render(window);

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(rtb));
        using var fs = File.Create(outputPath);
        encoder.Save(fs);
    }
}
