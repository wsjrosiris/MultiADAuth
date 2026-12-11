using System.Net;
using System.Threading;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public partial class AddProfileWindow : Window
{
    private readonly AdDiscoveryService _discovery = new();
    private readonly MachineJoinInfo _joinInfo = MachineJoinInfo.Detect();
    private readonly AdProfile? _existingProfile;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private bool _passwordVisible;

    public AdProfile? CreatedProfile { get; private set; }
    public string? EnteredPassword { get; private set; }

    public AddProfileWindow(AdProfile? existingProfile = null, bool? workgroupOverride = null)
    {
        _existingProfile = existingProfile;
        InitializeComponent();
        _imgLogo.Source = AppIconHelper.GetAppImageSource();

        // Clamp height cleanly to fit high-DPI laptops
        var workHeight = SystemParameters.WorkArea.Height;
        if (workHeight > 0 && Height > workHeight * 0.92)
            Height = Math.Max(MinHeight, workHeight * 0.92);

        var isWorkgroup = workgroupOverride ?? _joinInfo.IsWorkgroup;
        if (existingProfile is null && isWorkgroup)
            _chkNrpt.IsChecked = true;

        ApplyTexts(isWorkgroup);

        if (existingProfile is not null)
            PopulateFromExisting(existingProfile);
    }

    private void PopulateFromExisting(AdProfile profile)
    {
        _txtUpn.Text = profile.Upn;
        _txtDisplayName.Text = profile.DisplayName;
        _txtRealm.Text = profile.Realm;
        _txtDnsDomain.Text = profile.DnsDomain;
        _txtPatterns.Text = string.Join(", ", profile.HostPatterns);
        _txtKdcs.Text = string.Join(", ", profile.KdcAddresses);
        _txtKdcProxy.Text = profile.KdcProxyUrl ?? string.Empty;
        _txtDnsServers.Text = string.Join(", ", profile.DnsServers);

        _chkKerberos.IsChecked = profile.EnableKerberosInjection;
        _chkCredMan.IsChecked = profile.EnableCredentialManagerSync;
        _chkBrowser.IsChecked = profile.EnableBrowserAllowlist || profile.EnableZoneMap;
        _chkWinRm.IsChecked = profile.EnableWinRmTrustedHosts;
        _chkNrpt.IsChecked = profile.EnableNrpt;
        _chkCredSsp.IsChecked = profile.EnableCredSspDelegation;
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
        _txtPasswordPlain.Text = string.Empty;
        _chkNrpt.IsChecked = true;
        SetDiscoveryBanner(discoveryMessage, "SuccessBgBrush", "SuccessFgBrush", "SuccessDotBrush");
    }

    private void ApplyTexts(bool isWorkgroup)
    {
        var isEdit = _existingProfile is not null;
        Title = isEdit
            ? AppLanguage.L("AD-Profil bearbeiten", "Edit Active Directory Profile")
            : AppLanguage.L("Fremdes Active Directory verknüpfen", "Link External Active Directory");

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
        _lblPassword.Text = isEdit
            ? AppLanguage.L("Passwort (leer lassen = unverändert)", "Password (leave blank to keep)")
            : AppLanguage.L("Passwort", "Password");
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

        UpdatePasswordToggleMetadata();

        _txtDiscoveryStatus.Text = isEdit
            ? AppLanguage.L("Bestehendes Profil bearbeiten. Passwort leer lassen, um gespeichertes DPAPI-Passwort zu behalten.", "Editing existing profile. Leave password empty to retain stored DPAPI password.")
            : (isWorkgroup
                ? AppLanguage.L(
                    $"System: {_joinInfo.DisplayLabel} — Für private ADs 'Split-DNS Server' + NRPT oder 'KDC-Server' angeben.",
                    $"System: {_joinInfo.DisplayLabel} — For private ADs, specify 'Split-DNS Servers' + NRPT or 'KDC Servers'.")
                : AppLanguage.L(
                    "Tipp: UPN eingeben und auf 'Auto-Discovery' klicken, um Realm & KDCs automatisch zu erkennen.",
                    "Tip: Enter a UPN and click 'Auto-Discovery' to detect Realm & KDCs automatically."));
    }

    private void OnTogglePasswordClick(object sender, RoutedEventArgs e)
    {
        _passwordVisible = !_passwordVisible;
        if (_passwordVisible)
        {
            _txtPasswordPlain.Text = _pwdPassword.Password;
            _pwdPassword.Clear();
            _pwdPassword.Visibility = Visibility.Collapsed;
            _txtPasswordPlain.Visibility = Visibility.Visible;
            _txtPasswordPlain.Focus();
            _txtPasswordPlain.CaretIndex = _txtPasswordPlain.Text.Length;
        }
        else
        {
            _pwdPassword.Password = _txtPasswordPlain.Text;
            _txtPasswordPlain.Clear();
            _txtPasswordPlain.Visibility = Visibility.Collapsed;
            _pwdPassword.Visibility = Visibility.Visible;
            _pwdPassword.Focus();
        }
        UpdatePasswordToggleMetadata();
    }

    private void UpdatePasswordToggleMetadata()
    {
        var label = _passwordVisible
            ? AppLanguage.L("Passwort verbergen", "Hide Password")
            : AppLanguage.L("Passwort anzeigen", "Show Password");
        _btnTogglePassword.ToolTip = label;
        AutomationProperties.SetName(_btnTogglePassword, label);
        _pathEyeIcon.Data = Geometry.Parse(_passwordVisible
            ? "M1,8 C3.5,3.5 12.5,3.5 15,8 C12.5,12.5 3.5,12.5 1,8 Z M2,2 L14,14"
            : "M1,8 C3.5,3.5 12.5,3.5 15,8 C12.5,12.5 3.5,12.5 1,8 Z M8,10 A2,2 0 1 0 8,6 A2,2 0 1 0 8,10 Z");
    }

    private async void OnDiscoverClick(object sender, RoutedEventArgs e)
    {
        _validationBanner.Visibility = Visibility.Collapsed;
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
            var res = await _discovery.DiscoverAsync(input, _lifetimeCts.Token);
            if (_lifetimeCts.IsCancellationRequested)
                return;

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
        catch (OperationCanceledException)
        {
            // Window closing
        }
        catch (Exception ex)
        {
            SetDiscoveryBanner(
                AppLanguage.L($"Discovery-Fehler: {ex.Message}", $"Discovery error: {ex.Message}"),
                "DangerBgBrush", "DangerFgBrush", "DangerFgBrush");
        }
        finally
        {
            if (!_lifetimeCts.IsCancellationRequested)
                _btnDiscover.IsEnabled = true;
        }
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        _validationBanner.Visibility = Visibility.Collapsed;
        var upn = _txtUpn.Text.Trim();
        var password = _passwordVisible ? _txtPasswordPlain.Text : _pwdPassword.Password;

        if (string.IsNullOrWhiteSpace(upn))
        {
            ShowValidationError(AppLanguage.L("Bitte einen UPN oder DOMAIN\\user eingeben.", "Please enter a UPN or DOMAIN\\user."));
            return;
        }

        if (_existingProfile is null && string.IsNullOrEmpty(password))
        {
            ShowValidationError(AppLanguage.L("Bitte das Passwort für diesen AD-Account eingeben.", "Please enter the password for this AD account."));
            return;
        }

        var kdcProxyRaw = _txtKdcProxy.Text.Trim();
        if (!string.IsNullOrWhiteSpace(kdcProxyRaw) &&
            (!Uri.TryCreate(kdcProxyRaw, UriKind.Absolute, out var proxyUri) ||
             (proxyUri.Scheme != Uri.UriSchemeHttps && proxyUri.Scheme != Uri.UriSchemeHttp)))
        {
            ShowValidationError(AppLanguage.L("Ungültige KDC Proxy URL (muss mit https:// beginnen).", "Invalid KDC Proxy URL (must be an https:// URL)."));
            return;
        }

        var dnsServers = SplitCsv(_txtDnsServers.Text);
        foreach (var srv in dnsServers)
        {
            if (!IPAddress.TryParse(srv, out _))
            {
                ShowValidationError(AppLanguage.L($"Ungültige Split-DNS IP-Adresse: '{srv}'.", $"Invalid Split-DNS IP address: '{srv}'."));
                return;
            }
        }

        if (_chkNrpt.IsChecked == true && dnsServers.Count == 0)
        {
            ShowValidationError(AppLanguage.L(
                "Für 'NRPT Split-DNS' bitte mindestens eine AD-DNS-Server-IP angeben oder den Schalter deaktivieren.",
                "Specify at least one Split-DNS server IP for NRPT Split-DNS, or turn the toggle off."));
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
                Id = _existingProfile?.Id ?? Guid.NewGuid(),
                CreatedAtUtc = _existingProfile?.CreatedAtUtc ?? DateTimeOffset.UtcNow,
                Enabled = _existingProfile?.Enabled ?? true,
                DisplayName = string.IsNullOrWhiteSpace(_txtDisplayName.Text) ? realm : _txtDisplayName.Text.Trim(),
                Upn = upn,
                Realm = realm,
                DnsDomain = dnsDomain,
                HostPatterns = patterns,
                KdcAddresses = SplitCsv(_txtKdcs.Text),
                KdcProxyUrl = string.IsNullOrWhiteSpace(kdcProxyRaw) ? null : kdcProxyRaw,
                DnsServers = dnsServers,
                EnableKerberosInjection = _chkKerberos.IsChecked == true,
                EnableCredentialManagerSync = _chkCredMan.IsChecked == true,
                EnableBrowserAllowlist = _chkBrowser.IsChecked == true,
                EnableZoneMap = _chkBrowser.IsChecked == true,
                EnableWinRmTrustedHosts = _chkWinRm.IsChecked == true,
                EnableCredSspDelegation = _chkCredSsp.IsChecked == true,
                EnableNrpt = _chkNrpt.IsChecked == true && dnsServers.Count > 0
            };
            EnteredPassword = string.IsNullOrEmpty(password) ? null : password;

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

    protected override void OnClosed(EventArgs e)
    {
        try { _lifetimeCts.Cancel(); } catch { }
        _lifetimeCts.Dispose();
        _pwdPassword.Clear();
        _txtPasswordPlain.Clear();
        base.OnClosed(e);
    }

    private void ShowValidationError(string message)
    {
        _txtValidation.Text = message;
        _validationBanner.Visibility = Visibility.Visible;
    }

    private void SetDiscoveryBanner(string text, string bgKey, string fgKey, string dotKey)
    {
        _discoveryBanner.SetResourceReference(Border.BackgroundProperty, bgKey);
        _txtDiscoveryStatus.SetResourceReference(TextBlock.ForegroundProperty, fgKey);
        _discoveryDot.SetResourceReference(Shape.FillProperty, dotKey);
        _txtDiscoveryStatus.Text = text;
    }

    private static List<string> SplitCsv(string text)
        => text.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
               .Distinct(StringComparer.OrdinalIgnoreCase)
               .ToList();
}
