using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using Microsoft.Win32;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public partial class MainWindow : Window
{
    private const string CredentialProviderRegKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{7A3E5D12-8C91-4E2A-9B44-1C6F8A3D9E02}";
    private const string LockscreenRegKey = @"SOFTWARE\MultiAdAuth\Lockscreen";

    private readonly DpapiVault _vault;
    private readonly LsaKerberosManager _lsaManager;
    private readonly Func<Task<SyncReport>> _syncCallback;
    private readonly Action _purgeCallback;
    private readonly Action<AppLanguageKind> _onLanguageChanged;
    private readonly AgentPreviewData? _previewData;

    private SyncReport? _lastReport;
    private List<KerberosTicketInfo> _cachedTickets = [];
    private bool _suppressLangEvent;

    private static readonly string[] AvatarColors =
    [
        "#2563EB", "#0284C7", "#059669", "#7C3AED", "#D97706", "#DC2626"
    ];

    public MainWindow(
        DpapiVault vault,
        LsaKerberosManager lsaManager,
        Func<Task<SyncReport>> syncCallback,
        Action purgeCallback,
        Action<AppLanguageKind> onLanguageChanged,
        SyncReport? initialReport,
        AgentPreviewData? previewData = null)
    {
        InitializeComponent();
        _vault = vault;
        _lsaManager = lsaManager;
        _syncCallback = syncCallback;
        _purgeCallback = purgeCallback;
        _onLanguageChanged = onLanguageChanged;
        _previewData = previewData;
        _lastReport = previewData?.Report ?? initialReport;

        _imgLogo.Source = AppIconHelper.GetAppImageSource();

        ApplyLanguage();
        RefreshTickets();
        RefreshDiagnostics();
    }

    public void SelectTab(string tabName)
    {
        switch (tabName.ToLowerInvariant())
        {
            case "tickets":
                _navTickets.IsChecked = true;
                break;
            case "diagnostics":
                _navDiagnostics.IsChecked = true;
                break;
            default:
                _navProfiles.IsChecked = true;
                break;
        }
    }

    public void SetTestResourceAndEvaluate(string resource)
    {
        _txtTestResource.Text = resource;
        EvaluateRouting(resource);
    }

    public void ApplyLanguage()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.Invoke(ApplyLanguage);
            return;
        }

        _suppressLangEvent = true;
        _rbLangDe.IsChecked = AppLanguage.IsGerman;
        _rbLangEn.IsChecked = !AppLanguage.IsGerman;
        _suppressLangEvent = false;

        var userName = _previewData?.UserName ?? AgentPipeServer.GetCurrentUserName();
        var machineLabel = _previewData?.MachineLabel ?? MachineJoinInfo.Detect().DisplayLabel;

        Title = "Multi-AD Authentication Agent";
        _txtAppTitle.Text = "Multi-AD Authentication Agent";
        _txtHeaderUser.Text = $"{userName}  ·  {machineLabel}";

        _lblNavHeader.Text = AppLanguage.L("ARBEITSBEREICH", "WORKSPACE");
        _txtNavProfiles.Text = AppLanguage.L("Active Directorys", "Active Directories");
        _txtNavTickets.Text = AppLanguage.L("Kerberos Tickets", "Kerberos Tickets");
        _txtNavDiagnostics.Text = AppLanguage.L("Diagnose & SSO", "Diagnostics");

        _btnSync.Content = AppLanguage.L("Jetzt synchronisieren", "Synchronize Now");
        _btnPurge.Content = AppLanguage.L("Session-Tickets leeren", "Purge Session Tickets");

        _kpiTitle1.Text = AppLanguage.L("Verknüpfte ADs", "Linked Active Directories");
        _kpiTitle2.Text = AppLanguage.L("Kerberos Tickets (LSA)", "Kerberos Tickets (LSA)");
        _kpiTitle3.Text = AppLanguage.L("Geräte-Modus", "Machine Mode");
        _kpiTitle4.Text = AppLanguage.L("System-Service", "System Service");

        _lblTestTitle.Text = AppLanguage.L("Automatische Ressourcen- & UPN-Erkennung", "Automatic Resource & UPN Routing");
        _lblTestHint.Text = AppLanguage.L("Live-Auflösung für URL, UNC-Pfad, SPN oder FQDN", "Live matching for URL, UNC path, SPN, or FQDN");
        _txtTestResource.Tag = AppLanguage.L("https://app.corp-b.local oder \\\\srv.corp-b.local\\share", "https://app.corp-b.local or \\\\srv.corp-b.local\\share");
        _btnTest.Content = AppLanguage.L("Routing prüfen", "Test Routing");

        _txtProfilesSectionTitle.Text = AppLanguage.L("Verknüpfte Active Directorys", "Linked Active Directories");
        _txtProfilesSectionSub.Text = AppLanguage.L(
            "Automatisches SSO über LSA Kerberos, Credential Manager & Browser-Richtlinien",
            "Automatic SSO via LSA Kerberos, Credential Manager & Browser Policies");
        _btnAdd.Content = AppLanguage.L("+ AD verknüpfen", "+ Add Active Directory");
        _btnEmptyAdd.Content = AppLanguage.L("+ Erstes AD verknüpfen", "+ Link Your First Active Directory");
        _txtEmptyTitle.Text = AppLanguage.L("Noch kein fremdes Active Directory verknüpft", "No external Active Directory linked yet");
        _txtEmptyBody.Text = AppLanguage.L(
            "Fügen Sie ein fremdes AD-Profil hinzu, um Kerberos-, SMB-, Browser-, WinRM- und RDP-SSO zu aktivieren.",
            "Add an untrusted AD profile to activate Kerberos, SMB, Browser, WinRM, and RDP SSO.");

        _txtTicketsSectionTitle.Text = AppLanguage.L("Kerberos Ticket-Cache (Windows LSA)", "Kerberos Ticket Cache (Windows LSA)");
        _txtTicketsSectionSub.Text = AppLanguage.L(
            "Aktive TGTs und Service-Tickets (TGS) in dieser Windows-Anmeldesitzung",
            "Active TGTs and Service Tickets (TGS) in the current logon session");
        _btnRefreshTickets.Content = AppLanguage.L("Aktualisieren", "Refresh Tickets");
        _txtTicketFilter.Tag = AppLanguage.L("Nach Client, SPN, Realm oder KDC filtern...", "Filter by client, SPN, realm, or KDC...");
        _chkTgtOnly.Content = AppLanguage.L("Nur TGTs", "TGT Only");

        _thType.Text = AppLanguage.L("Typ", "Type");
        _thClient.Text = "Client";
        _thServer.Text = "Server / SPN";
        _thRealm.Text = "Realm";
        _thExpires.Text = AppLanguage.L("Gültig bis (Lokal)", "Expires (Local)");
        _thKdc.Text = "KDC";

        _txtDiagSectionTitle.Text = AppLanguage.L("System- & SSO-Diagnose", "System & SSO Readiness Diagnostics");
        _txtDiagSectionSub.Text = AppLanguage.L(
            "Live-Status von System-Dienst, LSA Kerberos, Browser-Policies, Split-DNS NRPT und Lockscreen Credential Provider",
            "Live status of System Service, LSA Kerberos, Browser Policies, Split-DNS NRPT, and Lockscreen Credential Provider");

        RefreshProfilesView();
        RenderTicketRows();
        RefreshDiagnostics();

        if (!string.IsNullOrWhiteSpace(_txtTestResource.Text))
            EvaluateRouting(_txtTestResource.Text);
    }

    public void UpdateReport(SyncReport report)
    {
        _lastReport = report;
        if (!Dispatcher.CheckAccess())
            Dispatcher.BeginInvoke(() => { RefreshProfilesView(); RefreshTickets(); RefreshDiagnostics(); });
        else
        {
            RefreshProfilesView();
            RefreshTickets();
            RefreshDiagnostics();
        }
    }

    private IReadOnlyList<AdProfile> GetCurrentProfiles()
        => _previewData?.Profiles ?? _vault.GetAllProfiles();

    private void RefreshProfilesView()
    {
        var profiles = GetCurrentProfiles();
        var report = _lastReport;
        var join = MachineJoinInfo.Detect();
        var isWorkgroup = _previewData?.IsWorkgroup ?? join.IsWorkgroup;

        _txtNavProfileCount.Text = profiles.Count.ToString();

        var serviceOk = report?.ServicePolicySynced == true;
        if (report is null)
        {
            _pillService.Background = (Brush)FindResource("WarningBgBrush");
            _dotService.Fill = (Brush)FindResource("WarningDotBrush");
            _txtServicePill.Foreground = (Brush)FindResource("WarningFgBrush");
            _txtServicePill.Text = AppLanguage.L("Nicht synchronisiert", "Not synced yet");
            _kpiVal4.Text = AppLanguage.L("Ausstehend", "Pending");
            _kpiSub4.Text = AppLanguage.L("Sync starten", "Run sync");
        }
        else if (serviceOk)
        {
            _pillService.Background = (Brush)FindResource("SuccessBgBrush");
            _dotService.Fill = (Brush)FindResource("SuccessDotBrush");
            _txtServicePill.Foreground = (Brush)FindResource("SuccessFgBrush");
            _txtServicePill.Text = AppLanguage.L($"Service OK · {report.SyncedAtUtc.LocalDateTime:HH:mm:ss}", $"Service OK · {report.SyncedAtUtc.LocalDateTime:HH:mm:ss}");
            _kpiVal4.Text = "OK";
            _kpiSub4.Text = AppLanguage.L($"Stand {report.SyncedAtUtc.LocalDateTime:HH:mm:ss}", $"Updated {report.SyncedAtUtc.LocalDateTime:HH:mm:ss}");
        }
        else
        {
            _pillService.Background = (Brush)FindResource("WarningBgBrush");
            _dotService.Fill = (Brush)FindResource("WarningDotBrush");
            _txtServicePill.Foreground = (Brush)FindResource("WarningFgBrush");
            _txtServicePill.Text = AppLanguage.L("Service-Warnung", "Service Warning");
            _kpiVal4.Text = AppLanguage.L("Warnung", "Warning");
            _kpiSub4.Text = report.ServicePolicyMessage;
        }

        _kpiVal1.Text = profiles.Count.ToString();
        var activeCount = report?.Profiles.Count(p => p.OverallSuccess) ?? 0;
        _kpiSub1.Text = AppLanguage.L($"{activeCount} von {profiles.Count} SSO aktiv", $"{activeCount} of {profiles.Count} SSO active");

        _kpiVal3.Text = isWorkgroup ? "Workgroup" : "Domain-Joined";
        _kpiSub3.Text = isWorkgroup
            ? AppLanguage.L("Split-DNS / NRPT bereit", "Split-DNS / NRPT ready")
            : (_previewData?.MachineLabel ?? join.DisplayLabel);

        _panelProfileCards.Children.Clear();
        _emptyProfilesCard.Visibility = profiles.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        for (int i = 0; i < profiles.Count; i++)
        {
            var p = profiles[i];
            var sync = report?.Profiles.FirstOrDefault(r => r.ProfileId == p.Id);
            _panelProfileCards.Children.Add(BuildProfileCard(p, sync, i));
        }
    }

    private Border BuildProfileCard(AdProfile profile, ProfileSyncResult? sync, int index)
    {
        var card = new Border
        {
            Style = (Style)FindResource("FluentCardStyle"),
            Padding = new Thickness(16, 14, 16, 14),
            Margin = new Thickness(0, 0, 0, 10)
        };

        var root = new Grid();
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        // Avatar badge
        var initials = GetInitials(profile.DisplayName, profile.Realm);
        var colorHex = AvatarColors[index % AvatarColors.Length];
        var avatar = new Border
        {
            Width = 42,
            Height = 42,
            CornerRadius = new CornerRadius(10),
            Background = new SolidColorBrush((Color)ColorConverter.ConvertFromString(colorHex)),
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 2, 0, 0),
            Child = new TextBlock
            {
                Text = initials,
                Foreground = Brushes.White,
                FontWeight = FontWeights.Bold,
                FontSize = 14,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            }
        };
        Grid.SetColumn(avatar, 0);
        root.Children.Add(avatar);

        // Profile Details
        var info = new StackPanel();
        var titleRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 4) };
        titleRow.Children.Add(new TextBlock
        {
            Text = profile.DisplayName,
            FontSize = 14.5,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        });

        titleRow.Children.Add(CreatePill(profile.Realm, "AccentSoftBrush", "AccentTextBrush"));
        info.Children.Add(titleRow);

        var upnText = new TextBlock
        {
            Text = $"{profile.Upn}  ·  KDC: {(profile.KdcAddresses.Count > 0 ? string.Join(", ", profile.KdcAddresses) : "DNS SRV")}",
            FontSize = 12.5,
            Foreground = (Brush)FindResource("TextSecondaryBrush"),
            Margin = new Thickness(0, 0, 0, 6)
        };
        info.Children.Add(upnText);

        var chipsRow = new WrapPanel();
        chipsRow.Children.Add(CreatePill(
            $"Patterns: {string.Join(", ", profile.HostPatterns)}",
            "SubtleSurfaceBrush",
            "TextSecondaryBrush",
            withBorder: true));

        if (profile.DnsServers.Count > 0)
        {
            chipsRow.Children.Add(CreatePill(
                $"DNS: {string.Join(", ", profile.DnsServers)}",
                "SubtleSurfaceBrush",
                "TextSecondaryBrush",
                withBorder: true));
        }

        if (sync is not null)
        {
            chipsRow.Children.Add(CreateStatusPill(
                sync.LsaKerberosOk ? AppLanguage.L("LSA Kerberos: Aktiv", "LSA Kerberos: Active") : AppLanguage.L("LSA Kerberos: Fehler", "LSA Kerberos: Error"),
                sync.LsaKerberosOk));
            chipsRow.Children.Add(CreateStatusPill(
                sync.CredManOk ? AppLanguage.L($"CredMan: {sync.CredManEntriesWritten} Ziele", $"CredMan: {sync.CredManEntriesWritten} targets") : AppLanguage.L("CredMan: Fehler", "CredMan: Error"),
                sync.CredManOk));
        }
        else
        {
            chipsRow.Children.Add(CreatePill(AppLanguage.L("Bereit für Sync", "Pending sync"), "WarningBgBrush", "WarningFgBrush"));
        }

        info.Children.Add(chipsRow);
        Grid.SetColumn(info, 2);
        root.Children.Add(info);

        // Right Actions
        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center
        };

        var btnTest = new Button
        {
            Style = (Style)FindResource("SecondaryButtonStyle"),
            Content = AppLanguage.L("Testen", "Test"),
            Padding = new Thickness(11, 6, 11, 6),
            FontSize = 12,
            Margin = new Thickness(0, 0, 8, 0)
        };
        btnTest.Click += (_, _) =>
        {
            var sampleHost = string.IsNullOrWhiteSpace(profile.DnsDomain) ? profile.Realm.ToLowerInvariant() : $"https://app.{profile.DnsDomain}";
            SetTestResourceAndEvaluate(sampleHost);
        };
        actions.Children.Add(btnTest);

        var btnRemove = new Button
        {
            Style = (Style)FindResource("DangerOutlineButtonStyle"),
            Content = AppLanguage.L("Entfernen", "Remove")
        };
        btnRemove.Click += async (_, _) => await RemoveProfileAsync(profile);
        actions.Children.Add(btnRemove);

        Grid.SetColumn(actions, 4);
        root.Children.Add(actions);

        card.Child = root;
        return card;
    }

    private void RefreshTickets()
    {
        _cachedTickets = _previewData?.Tickets ?? _lsaManager.QueryTicketCache().ToList();
        _txtNavTicketCount.Text = _cachedTickets.Count.ToString();
        _kpiVal2.Text = _cachedTickets.Count.ToString();
        var tgtCount = _cachedTickets.Count(t => t.IsTgt);
        _kpiSub2.Text = AppLanguage.L($"{tgtCount} TGTs aktiv", $"{tgtCount} TGTs active");
        RenderTicketRows();
    }

    private void RenderTicketRows()
    {
        _panelTicketRows.Children.Clear();
        var filter = _txtTicketFilter.Text.Trim();
        var tgtOnly = _chkTgtOnly.IsChecked == true;

        var items = _cachedTickets
            .Where(t => !tgtOnly || t.IsTgt)
            .Where(t => string.IsNullOrWhiteSpace(filter)
                     || t.ClientName.Contains(filter, StringComparison.OrdinalIgnoreCase)
                     || t.ClientRealm.Contains(filter, StringComparison.OrdinalIgnoreCase)
                     || t.ServerName.Contains(filter, StringComparison.OrdinalIgnoreCase)
                     || t.ServerRealm.Contains(filter, StringComparison.OrdinalIgnoreCase)
                     || t.KdcCalled.Contains(filter, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(t => t.IsTgt)
            .ThenBy(t => t.ServerRealm)
            .ToList();

        if (items.Count == 0)
        {
            _panelTicketRows.Children.Add(new TextBlock
            {
                Text = AppLanguage.L("Keine passenden Kerberos-Tickets gefunden.", "No matching Kerberos tickets found."),
                Foreground = (Brush)FindResource("TextMutedBrush"),
                Margin = new Thickness(18, 22, 18, 22),
                FontSize = 12.5
            });
            return;
        }

        for (int i = 0; i < items.Count; i++)
        {
            var t = items[i];
            var rowBorder = new Border
            {
                BorderBrush = (Brush)FindResource("BorderBrushSubtle"),
                BorderThickness = new Thickness(0, 0, 0, i == items.Count - 1 ? 0 : 1),
                Padding = new Thickness(16, 10, 16, 10)
            };

            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(72) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.2, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.5, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.9, GridUnitType.Star) });

            var typeBadge = CreatePill(
                t.IsTgt ? "TGT" : "TGS",
                t.IsTgt ? "SuccessBgBrush" : "AccentSoftBrush",
                t.IsTgt ? "SuccessFgBrush" : "AccentTextBrush");
            typeBadge.HorizontalAlignment = HorizontalAlignment.Left;
            typeBadge.Margin = new Thickness(0);
            Grid.SetColumn(typeBadge, 0);
            row.Children.Add(typeBadge);

            row.Children.Add(CreateCellText($"{t.ClientName}@{t.ClientRealm}", 1, isSemiBold: true));
            row.Children.Add(CreateCellText(t.ServerName, 2));
            row.Children.Add(CreateCellText(t.ServerRealm, 3));
            row.Children.Add(CreateCellText(t.EndTimeUtc == DateTimeOffset.MinValue ? "-" : t.EndTimeUtc.LocalDateTime.ToString("yyyy-MM-dd HH:mm"), 4));
            row.Children.Add(CreateCellText(string.IsNullOrWhiteSpace(t.KdcCalled) ? "-" : t.KdcCalled, 5));

            rowBorder.Child = row;
            _panelTicketRows.Children.Add(rowBorder);
        }
    }

    private void RefreshDiagnostics()
    {
        _panelDiagnosticCards.Children.Clear();
        var join = MachineJoinInfo.Detect();
        var cpInstalled = _previewData?.LockscreenInstalled ?? IsCredentialProviderRegistered();
        var configuredDomains = ReadLockscreenDomains();
        var serviceOk = _lastReport?.ServicePolicySynced == true;

        _panelDiagnosticCards.Children.Add(BuildDiagnosticCard(
            AppLanguage.L("System-Service (LocalSystem IPC)", "System Service (LocalSystem IPC)"),
            serviceOk,
            _lastReport is null || string.IsNullOrWhiteSpace(_lastReport.ServicePolicyMessage)
                ? AppLanguage.L("Noch keine Synchronisation durchgeführt.", "No synchronization completed yet.")
                : _lastReport.ServicePolicyMessage,
            @"Pipe: \\.\pipe\MultiAdAuth.Service  |  HKLM Kerberos HostToRealm & Browser GPO"));

        _panelDiagnosticCards.Children.Add(BuildDiagnosticCard(
            AppLanguage.L("Windows Lockscreen Credential Provider", "Windows Lockscreen Credential Provider"),
            cpInstalled,
            cpInstalled
                ? AppLanguage.L("Registriert unter LogonUI.exe (CLSID {7A3E5D12-8C91-4E2A-9B44-1C6F8A3D9E02}).", "Registered in LogonUI.exe (CLSID {7A3E5D12-8C91-4E2A-9B44-1C6F8A3D9E02}).")
                : AppLanguage.L("Nicht registriert. Installation über 'multiad.exe lockscreen install'.", "Not registered. Install via 'multiad.exe lockscreen install'."),
            configuredDomains.Length > 0
                ? AppLanguage.L($"Lockscreen-Domänen: {configuredDomains}", $"Lockscreen domains: {configuredDomains}")
                : AppLanguage.L("Freie UPN- und Domäneneingabe am Lockscreen aktiv", "Manual domain and UPN entry enabled on lockscreen")));

        _panelDiagnosticCards.Children.Add(BuildDiagnosticCard(
            AppLanguage.L("Maschinen-Status & Workgroup / NRPT Split-DNS", "Machine Join Status & Workgroup / NRPT Split-DNS"),
            true,
            _previewData?.MachineLabel ?? join.DisplayLabel,
            join.IsWorkgroup
                ? AppLanguage.L("Workgroup-Modus aktiv: NRPT Split-DNS, Intranet ZoneMap & WinRM TrustedHosts aktiviert.", "Workgroup mode active: NRPT Split-DNS, Intranet ZoneMap & WinRM TrustedHosts enabled.")
                : AppLanguage.L("Domain-Joined-Modus: Direkte Kerberos-Referrals + HostToRealm für fremde Forests aktiv.", "Domain-joined mode: HostToRealm + KdcNames overrides active for untrusted forests.")));

        _panelDiagnosticCards.Children.Add(BuildDiagnosticCard(
            AppLanguage.L("Benutzer-Tresor & LSA Security", "User Credential Vault & LSA Security"),
            true,
            AppLanguage.L("Zugangsdaten werden pro Benutzer mit Windows DPAPI (CurrentUser) verschlüsselt.", "Credentials are encrypted per user via Windows DPAPI (CurrentUser)."),
            $@"Vault: {System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MultiAdAuth", "vault.json")}  |  Credential Guard compatible"));
    }

    private Border BuildDiagnosticCard(string title, bool healthy, string status, string detail)
    {
        var card = new Border
        {
            Style = (Style)FindResource("FluentCardStyle"),
            Padding = new Thickness(16, 14, 16, 14),
            Margin = new Thickness(0, 0, 0, 10)
        };

        var stack = new StackPanel();
        var top = new Grid { Margin = new Thickness(0, 0, 0, 4) };
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        top.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        top.Children.Add(new TextBlock { Text = title, FontSize = 14, FontWeight = FontWeights.SemiBold });
        var badge = CreateStatusPill(healthy ? "OK" : AppLanguage.L("Hinweis", "Info"), healthy);
        Grid.SetColumn(badge, 1);
        top.Children.Add(badge);

        stack.Children.Add(top);
        stack.Children.Add(new TextBlock { Text = status, FontSize = 12.5, Foreground = (Brush)FindResource("TextSecondaryBrush"), Margin = new Thickness(0, 0, 0, 4), TextWrapping = TextWrapping.Wrap });
        stack.Children.Add(new TextBlock { Text = detail, FontSize = 11.5, Foreground = (Brush)FindResource("TextMutedBrush"), TextWrapping = TextWrapping.Wrap });

        card.Child = stack;
        return card;
    }

    private TextBlock CreateCellText(string text, int column, bool isSemiBold = false)
    {
        var tb = new TextBlock
        {
            Text = text,
            FontSize = 12,
            FontWeight = isSemiBold ? FontWeights.SemiBold : FontWeights.Normal,
            Foreground = (Brush)FindResource(isSemiBold ? "TextPrimaryBrush" : "TextSecondaryBrush"),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
            Margin = new Thickness(0, 0, 8, 0)
        };
        Grid.SetColumn(tb, column);
        return tb;
    }

    private Border CreatePill(string text, string bgKey, string fgKey, bool withBorder = false)
    {
        return new Border
        {
            Background = (Brush)FindResource(bgKey),
            BorderBrush = withBorder ? (Brush)FindResource("BorderBrushSubtle") : Brushes.Transparent,
            BorderThickness = new Thickness(withBorder ? 1 : 0),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 3, 8, 3),
            Margin = new Thickness(0, 2, 6, 2),
            Child = new TextBlock
            {
                Text = text,
                FontSize = 11,
                FontWeight = FontWeights.SemiBold,
                Foreground = (Brush)FindResource(fgKey)
            }
        };
    }

    private Border CreateStatusPill(string text, bool ok)
    {
        var bgKey = ok ? "SuccessBgBrush" : "WarningBgBrush";
        var fgKey = ok ? "SuccessFgBrush" : "WarningFgBrush";
        var dotKey = ok ? "SuccessDotBrush" : "WarningDotBrush";

        var sp = new StackPanel { Orientation = Orientation.Horizontal };
        sp.Children.Add(new Ellipse
        {
            Width = 6,
            Height = 6,
            Fill = (Brush)FindResource(dotKey),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0)
        });
        sp.Children.Add(new TextBlock
        {
            Text = text,
            FontSize = 11,
            FontWeight = FontWeights.SemiBold,
            Foreground = (Brush)FindResource(fgKey)
        });

        return new Border
        {
            Background = (Brush)FindResource(bgKey),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 3, 8, 3),
            Margin = new Thickness(0, 2, 6, 2),
            Child = sp
        };
    }

    private void EvaluateRouting(string input)
    {
        var trimmed = input.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            _routingResultBanner.Visibility = Visibility.Collapsed;
            return;
        }

        _routingResultBanner.Visibility = Visibility.Visible;
        var match = RoutingMatcher.ResolveBestMatch(trimmed, GetCurrentProfiles());
        if (match is null)
        {
            _routingResultBanner.Background = (Brush)FindResource("SubtleSurfaceBrush");
            _routingDot.Fill = (Brush)FindResource("TextMutedBrush");
            _txtRoutingResult.Foreground = (Brush)FindResource("TextSecondaryBrush");
            _txtRoutingResult.Text = AppLanguage.L(
                "Kein passendes Fremd-AD-Profil → Standard-Domäne / Windows-Standardanmeldung wird genutzt.",
                "No matching external AD profile → Windows default domain credentials will be used.");
        }
        else
        {
            _routingResultBanner.Background = (Brush)FindResource("SuccessBgBrush");
            _routingDot.Fill = (Brush)FindResource("SuccessDotBrush");
            _txtRoutingResult.Foreground = (Brush)FindResource("SuccessFgBrush");
            _txtRoutingResult.Text = AppLanguage.L(
                $"Treffer: {match.Profile.Upn}  ·  Realm {match.Profile.Realm}  ·  Pattern '{match.MatchedPattern}'  ·  SSO aktiv",
                $"Matched: {match.Profile.Upn}  ·  Realm {match.Profile.Realm}  ·  Pattern '{match.MatchedPattern}'  ·  SSO Active");
        }
    }

    private void ShowToast(string message, bool isSuccess = true)
    {
        _toastBanner.Background = (Brush)FindResource(isSuccess ? "SuccessBgBrush" : "WarningBgBrush");
        _toastBanner.BorderBrush = (Brush)FindResource(isSuccess ? "SuccessDotBrush" : "WarningDotBrush");
        _txtToast.Foreground = (Brush)FindResource(isSuccess ? "SuccessFgBrush" : "WarningFgBrush");
        _txtToast.Text = message;
        _toastBanner.Visibility = Visibility.Visible;
    }

    private async Task RemoveProfileAsync(AdProfile profile)
    {
        if (_previewData is not null)
            return;

        var confirm = MessageBox.Show(
            this,
            AppLanguage.L(
                $"Soll das AD-Profil '{profile.Upn}' ({profile.Realm}) inklusive Session-Tickets und System-Routing entfernt werden?",
                $"Remove AD profile '{profile.Upn}' ({profile.Realm}) including session tickets and system routing?"),
            AppLanguage.L("Profil entfernen", "Remove Profile"),
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
            return;

        var coordinator = new MultiAdSyncCoordinator(_vault, _lsaManager);
        await coordinator.RemoveProfileCompletelyAsync(profile.Id);
        await RunSyncAsync();
        ShowToast(AppLanguage.L($"Profil {profile.Upn} entfernt.", $"Removed profile {profile.Upn}."));
    }

    private async Task RunSyncAsync()
    {
        if (_previewData is not null)
            return;

        _btnSync.IsEnabled = false;
        try
        {
            _lastReport = await _syncCallback();
            RefreshProfilesView();
            RefreshTickets();
            RefreshDiagnostics();
            ShowToast(AppLanguage.L("Synchronisation mit LSA Kerberos & System-Service abgeschlossen.", "Synchronization with LSA Kerberos & System Service completed."));
        }
        finally
        {
            _btnSync.IsEnabled = true;
        }
    }

    private void OnNavChanged(object sender, RoutedEventArgs e)
    {
        if (_viewProfiles is null || _viewTickets is null || _viewDiagnostics is null)
            return;

        _viewProfiles.Visibility = _navProfiles.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        _viewTickets.Visibility = _navTickets.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        _viewDiagnostics.Visibility = _navDiagnostics.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnLanguageRadioChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressLangEvent)
            return;

        var lang = _rbLangDe.IsChecked == true ? AppLanguageKind.German : AppLanguageKind.English;
        _onLanguageChanged(lang);
    }

    private void OnToggleThemeClick(object sender, RoutedEventArgs e)
    {
        ThemePalette.Apply(!ThemePalette.IsDark);
        _pathThemeIcon.Data = ThemePalette.IsDark
            ? Geometry.Parse("M8,3 V1 M8,15 V13 M3,8 H1 M15,8 H13 M4.5,4.5 L3.1,3.1 M12.9,12.9 L11.5,11.5 M11.5,4.5 L12.9,3.1 M3.1,12.9 L4.5,11.5 M8,11 A3,3 0 1 0 8,5 A3,3 0 1 0 8,11 Z")
            : Geometry.Parse("M8,1 A7,7 0 1 0 15,8 A5.2,5.2 0 1 1 8,1 Z");
    }

    private async void OnAddProfileClick(object sender, RoutedEventArgs e)
    {
        if (_previewData is not null)
            return;

        var dlg = new AddProfileWindow { Owner = this };
        if (dlg.ShowDialog() != true || dlg.CreatedProfile is null)
            return;

        _vault.SaveProfile(dlg.CreatedProfile, dlg.EnteredPassword);
        await RunSyncAsync();
        ShowToast(AppLanguage.L($"AD-Profil {dlg.CreatedProfile.Upn} gespeichert und synchronisiert.", $"Saved and synced AD profile {dlg.CreatedProfile.Upn}."));
    }

    private async void OnSyncClick(object sender, RoutedEventArgs e) => await RunSyncAsync();

    private void OnPurgeClick(object sender, RoutedEventArgs e)
    {
        _purgeCallback();
        RefreshTickets();
        ShowToast(AppLanguage.L("Alle Session-Tickets & CredMan-Einträge entfernt.", "All session tickets & CredMan entries purged."), isSuccess: false);
    }

    private void OnTestClick(object sender, RoutedEventArgs e) => EvaluateRouting(_txtTestResource.Text);
    private void OnTestResourceTextChanged(object sender, TextChangedEventArgs e) => EvaluateRouting(_txtTestResource.Text);
    private void OnRefreshTicketsClick(object sender, RoutedEventArgs e) => RefreshTickets();
    private void OnTicketFilterChanged(object sender, RoutedEventArgs e) => RenderTicketRows();
    private void OnDismissToastClick(object sender, RoutedEventArgs e) => _toastBanner.Visibility = Visibility.Collapsed;

    private void OnMinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void OnMaximizeClick(object sender, RoutedEventArgs e)
        => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();

    private static string GetInitials(string displayName, string realm)
    {
        var source = string.IsNullOrWhiteSpace(displayName) ? realm : displayName;
        var parts = source.Split([' ', '.', '-', '_'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
            return $"{char.ToUpperInvariant(parts[0][0])}{char.ToUpperInvariant(parts[1][0])}";
        return source.Length >= 2 ? source[..2].ToUpperInvariant() : source.ToUpperInvariant();
    }

    private static bool IsCredentialProviderRegistered()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(CredentialProviderRegKey);
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    private static string ReadLockscreenDomains()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(LockscreenRegKey);
            return key?.GetValue("Domains") as string ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }
}
