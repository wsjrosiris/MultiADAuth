using System.Windows;
using System.Windows.Media;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public partial class AddProfileWindow : Window
{
    private readonly AdDiscoveryService _discovery = new();
    private readonly MachineJoinInfo _joinInfo = MachineJoinInfo.Detect();
    private bool _passwordVisible;

    public AdProfile? CreatedProfile { get; private set; }
    public string? EnteredPassword { get; private set; }

    public AddProfileWindow(bool? workgroupOverride = null)
    {
        InitializeComponent();
        _imgLogo.Source = AppIconHelper.GetAppImageSource();

        var isWorkgroup = workgroupOverride ?? _joinInfo.IsWorkgroup;
        if (isWorkgroup)
            _chkNrpt.IsChecked = true;

        ApplyTexts(isWorkgroup);
    }

    public void PrepopulateSampleDiscovery(
        string upn,
        string displayName,
        string realm,
        string dnsDomain,
        string patterns,
        string kdcs,
        string dnsServers,
        string discoveryMessage)
    {
        _txtUpn.Text = upn;
        _txtDisplayName.Text = displayName;
        _txtRealm.Text = realm;
        _txtDnsDomain.Text = dnsDomain;
        _txtPatterns.Text = patterns;
        _txtKdcs.Text = kdcs;
        _txtDnsServers.Text = dnsServers;
        _pwdPassword.Password = "DemoPasswordPlaceholder!";
        _chkNrpt.IsChecked = true;
        SetDiscoveryBanner(discoveryMessage, "SuccessBgBrush", "SuccessFgBrush", "SuccessDotBrush");
    }

    private void ApplyTexts(bool isWorkgroup)
    {
        Title = AppLanguage.L("Fremdes Active Directory verknüpfen", "Link External Active Directory");
        _txtHeaderTitle.Text = Title;
        _txtHeaderSubtitle.Text = AppLanguage.L(
            "Pro Benutzer per Windows DPAPI verschlüsselt · Automatisches LSA Kerberos-, CredMan- & Browser-SSO",
            "Encrypted per user via Windows DPAPI · Automatic LSA Kerberos, CredMan & Browser SSO");

        _txtSec1Title.Text = AppLanguage.L("KONTO & ZUGANGSDATEN", "ACCOUNT & CREDENTIALS");
        _txtSec2Title.Text = AppLanguage.L("KERBEROS- & DNS-ROUTING", "KERBEROS & DNS ROUTING");
        _txtSec3Title.Text = AppLanguage.L("SSO-INTEGRATIONSMODULE", "SSO INTEGRATION MODULES");

        _lblUpn.Text = AppLanguage.L("UPN / Benutzerkonto", "UPN / Account");
        _txtUpn.Tag = AppLanguage.L("z. B. max@corp-b.local", "e.g. max@corp-b.local");
        _btnDiscover.Content = "Auto-Discovery";
        _lblPassword.Text = AppLanguage.L("Passwort", "Password");
        _lblDisplayName.Text = AppLanguage.L("Anzeigename (optional)", "Display Name (optional)");
        _txtDisplayName.Tag = AppLanguage.L("z. B. Partner B AD", "e.g. Partner B AD");

        _lblRealm.Text = "Kerberos Realm";
        _lblDnsDomain.Text = AppLanguage.L("DNS-Domäne", "DNS Domain");
        _lblPatterns.Text = "Host-Patterns";
        _lblKdcs.Text = AppLanguage.L("KDC-Server", "KDC Servers");
        _txtKdcs.Tag = AppLanguage.L("Optional (leer = DNS SRV)", "Optional (empty = DNS SRV)");
        _lblKdcProxy.Text = "KDC Proxy URL";
        _txtKdcProxy.Tag = AppLanguage.L("Optional, https://kdc.corp-b.local/KdcProxy", "Optional, https://kdc.corp-b.local/KdcProxy");
        _lblDnsServers.Text = AppLanguage.L("Split-DNS Server", "Split-DNS Servers");
        _txtDnsServers.Tag = AppLanguage.L("Optional für NRPT, z. B. 10.20.0.10", "Optional for NRPT, e.g. 10.20.0.10");

        _chkKerberos.Content = AppLanguage.L("Kerberos LSA-Injection", "Kerberos LSA Injection");
        _chkCredMan.Content = AppLanguage.L("Credential Manager (SMB / RDP)", "Credential Manager (SMB / RDP)");
        _chkBrowser.Content = AppLanguage.L("Edge / Chrome SSO & ZoneMap", "Edge / Chrome SSO & ZoneMap");
        _chkWinRm.Content = AppLanguage.L("WinRM TrustedHosts", "WinRM TrustedHosts");
        _chkNrpt.Content = AppLanguage.L("NRPT Split-DNS (Workgroup / VPN)", "NRPT Split-DNS (Workgroup / VPN)");
        _chkCredSsp.Content = AppLanguage.L("RDP CredSSP (TERMSRV/*)", "RDP CredSSP (TERMSRV/*)");

        _btnCancel.Content = AppLanguage.L("Abbrechen", "Cancel");
        _btnSave.Content = AppLanguage.L("Speichern & Synchronisieren", "Save & Synchronize");

        _txtDiscoveryStatus.Text = isWorkgroup
            ? AppLanguage.L(
                $"System: {_joinInfo.DisplayLabel} — Für private ADs 'Split-DNS Server' + NRPT oder 'KDC-Server' angeben.",
                $"System: {_joinInfo.DisplayLabel} — For private ADs, specify 'Split-DNS Servers' + NRPT or 'KDC Servers'.")
            : AppLanguage.L(
                "Tipp: UPN eingeben und auf 'Auto-Discovery' klicken, um Realm & KDCs automatisch zu erkennen.",
                "Tip: Enter a UPN and click 'Auto-Discovery' to detect Realm & KDCs automatically.");
    }

    private void OnTogglePasswordClick(object sender, RoutedEventArgs e)
    {
        _passwordVisible = !_passwordVisible;
        if (_passwordVisible)
        {
            _txtPasswordPlain.Text = _pwdPassword.Password;
            _pwdPassword.Visibility = Visibility.Collapsed;
            _txtPasswordPlain.Visibility = Visibility.Visible;
            _txtPasswordPlain.Focus();
            _txtPasswordPlain.CaretIndex = _txtPasswordPlain.Text.Length;
        }
        else
        {
            _pwdPassword.Password = _txtPasswordPlain.Text;
            _txtPasswordPlain.Visibility = Visibility.Collapsed;
            _pwdPassword.Visibility = Visibility.Visible;
            _pwdPassword.Focus();
        }
    }

    private async void OnDiscoverClick(object sender, RoutedEventArgs e)
    {
        var input = _txtUpn.Text.Trim();
        if (string.IsNullOrWhiteSpace(input))
        {
            SetDiscoveryBanner(
                AppLanguage.L("Bitte zuerst einen UPN (z. B. max@corp-b.local) eingeben.", "Please enter a UPN first (e.g. max@corp-b.local)."),
                "DangerBgBrush", "DangerFgBrush", "DangerFgBrush");
            return;
        }

        _btnDiscover.IsEnabled = false;
        SetDiscoveryBanner(
            AppLanguage.L("Suche Kerberos/LDAP SRV-Einträge via DNS...", "Searching Kerberos/LDAP SRV records via DNS..."),
            "AccentSoftBrush", "AccentTextBrush", "AccentBrush");

        try
        {
            var res = await _discovery.DiscoverAsync(input);
            if (!string.IsNullOrWhiteSpace(res.Realm))
                _txtRealm.Text = res.Realm;
            if (!string.IsNullOrWhiteSpace(res.CandidateDomain))
                _txtDnsDomain.Text = res.CandidateDomain;
            if (string.IsNullOrWhiteSpace(_txtPatterns.Text) && res.SuggestedHostPatterns.Count > 0)
                _txtPatterns.Text = string.Join(", ", res.SuggestedHostPatterns);
            if (res.KdcEndpoints.Count > 0)
                _txtKdcs.Text = string.Join(", ", res.KdcEndpoints.Select(k => k.Host));

            if (res.Success)
            {
                var bg = res.IsAnyKdcReachable ? "SuccessBgBrush" : "WarningBgBrush";
                var fg = res.IsAnyKdcReachable ? "SuccessFgBrush" : "WarningFgBrush";
                var dot = res.IsAnyKdcReachable ? "SuccessDotBrush" : "WarningDotBrush";
                SetDiscoveryBanner(
                    AppLanguage.L(
                        $"Gefunden: {res.KdcEndpoints.Count} KDC(s), erreichbar={res.IsAnyKdcReachable}.",
                        $"Found: {res.KdcEndpoints.Count} KDC(s), reachable={res.IsAnyKdcReachable}."),
                    bg, fg, dot);
            }
            else
            {
                SetDiscoveryBanner(
                    AppLanguage.L(
                        $"Keine DNS-SRV-Records gefunden ({string.Join(" ", res.Diagnostics)}).",
                        $"No DNS SRV records found ({string.Join(" ", res.Diagnostics)})."),
                    "WarningBgBrush", "WarningFgBrush", "WarningDotBrush");
            }
        }
        catch (Exception ex)
        {
            SetDiscoveryBanner(
                AppLanguage.L($"Discovery-Fehler: {ex.Message}", $"Discovery error: {ex.Message}"),
                "DangerBgBrush", "DangerFgBrush", "DangerFgBrush");
        }
        finally
        {
            _btnDiscover.IsEnabled = true;
        }
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        var upn = _txtUpn.Text.Trim();
        var password = _passwordVisible ? _txtPasswordPlain.Text : _pwdPassword.Password;

        if (string.IsNullOrWhiteSpace(upn))
        {
            ShowValidationError(AppLanguage.L("Bitte einen UPN oder DOMAIN\\user eingeben.", "Please enter a UPN or DOMAIN\\user."));
            return;
        }

        if (string.IsNullOrEmpty(password))
        {
            ShowValidationError(AppLanguage.L("Bitte das Passwort für diesen AD-Account eingeben.", "Please enter the password for this AD account."));
            return;
        }

        try
        {
            var (_, parsedDomain) = AdProfile.ParseIdentity(upn, _txtDnsDomain.Text);
            var dnsDomain = string.IsNullOrWhiteSpace(_txtDnsDomain.Text) ? parsedDomain.ToLowerInvariant() : _txtDnsDomain.Text.Trim().ToLowerInvariant();
            var realm = string.IsNullOrWhiteSpace(_txtRealm.Text) ? dnsDomain.ToUpperInvariant() : _txtRealm.Text.Trim().ToUpperInvariant();

            var patterns = SplitCsv(_txtPatterns.Text);
            if (patterns.Count == 0 && !string.IsNullOrWhiteSpace(dnsDomain))
                patterns = [$"*.{dnsDomain}", dnsDomain];

            CreatedProfile = new AdProfile
            {
                DisplayName = string.IsNullOrWhiteSpace(_txtDisplayName.Text) ? realm : _txtDisplayName.Text.Trim(),
                Upn = upn,
                Realm = realm,
                DnsDomain = dnsDomain,
                HostPatterns = patterns,
                KdcAddresses = SplitCsv(_txtKdcs.Text),
                KdcProxyUrl = string.IsNullOrWhiteSpace(_txtKdcProxy.Text) ? null : _txtKdcProxy.Text.Trim(),
                DnsServers = SplitCsv(_txtDnsServers.Text),
                EnableKerberosInjection = _chkKerberos.IsChecked == true,
                EnableCredentialManagerSync = _chkCredMan.IsChecked == true,
                EnableBrowserAllowlist = _chkBrowser.IsChecked == true,
                EnableZoneMap = _chkBrowser.IsChecked == true,
                EnableWinRmTrustedHosts = _chkWinRm.IsChecked == true,
                EnableCredSspDelegation = _chkCredSsp.IsChecked == true,
                EnableNrpt = _chkNrpt.IsChecked == true && SplitCsv(_txtDnsServers.Text).Count > 0
            };
            EnteredPassword = password;

            DialogResult = true;
            Close();
        }
        catch (Exception ex)
        {
            ShowValidationError(ex.Message);
        }
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ShowValidationError(string message)
    {
        _txtValidation.Text = message;
        _validationBanner.Visibility = Visibility.Visible;
    }

    private void SetDiscoveryBanner(string text, string bgKey, string fgKey, string dotKey)
    {
        _discoveryBanner.Background = (Brush)FindResource(bgKey);
        _txtDiscoveryStatus.Foreground = (Brush)FindResource(fgKey);
        _discoveryDot.Fill = (Brush)FindResource(dotKey);
        _txtDiscoveryStatus.Text = text;
    }

    private static List<string> SplitCsv(string text)
        => text.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
               .Distinct(StringComparer.OrdinalIgnoreCase)
               .ToList();
}
