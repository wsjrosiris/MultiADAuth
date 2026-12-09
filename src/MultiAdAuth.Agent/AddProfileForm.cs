using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public sealed class AddProfileForm : Form
{
    private readonly TextBox _txtUpn = new() { PlaceholderText = AppLanguage.L("z. B. max@corp-b.local", "e.g. max@corp-b.local") };
    private readonly TextBox _txtPassword = new() { UseSystemPasswordChar = true };
    private readonly TextBox _txtDisplayName = new() { PlaceholderText = AppLanguage.L("Optional, z. B. Kunde B AD", "Optional, e.g. Partner B AD") };
    private readonly TextBox _txtRealm = new() { PlaceholderText = "CORP-B.LOCAL" };
    private readonly TextBox _txtDnsDomain = new() { PlaceholderText = "corp-b.local" };
    private readonly TextBox _txtPatterns = new() { PlaceholderText = "*.corp-b.local, corp-b.local" };
    private readonly TextBox _txtKdcs = new() { PlaceholderText = AppLanguage.L("Optional (leer = DNS SRV)", "Optional (empty = DNS SRV)") };
    private readonly TextBox _txtKdcProxy = new() { PlaceholderText = AppLanguage.L("Optional, z. B. https://kdc.corp-b.local/KdcProxy", "Optional, e.g. https://kdc.corp-b.local/KdcProxy") };
    private readonly TextBox _txtDnsServers = new() { PlaceholderText = AppLanguage.L("Optional für Split-DNS/NRPT, z. B. 10.20.0.10", "Optional for Split-DNS/NRPT, e.g. 10.20.0.10") };

    private readonly CheckBox _chkKerberos = new() { Text = AppLanguage.L("Kerberos LSA-Injection (KerbAddExtraCredentials)", "Kerberos LSA injection (KerbAddExtraCredentials)"), Checked = true, AutoSize = true };
    private readonly CheckBox _chkCredMan = new() { Text = AppLanguage.L("Windows Credential Manager (SMB / RDP / NTLM-Fallback)", "Windows Credential Manager (SMB / RDP / NTLM fallback)"), Checked = true, AutoSize = true };
    private readonly CheckBox _chkBrowser = new() { Text = AppLanguage.L("Edge / Chrome SSO-Allowlist + Intranet ZoneMap", "Edge / Chrome SSO allowlist + Intranet ZoneMap"), Checked = true, AutoSize = true };
    private readonly CheckBox _chkWinRm = new() { Text = AppLanguage.L("WinRM Client TrustedHosts (für Workgroup/Untrusted)", "WinRM Client TrustedHosts (for workgroup/untrusted)"), Checked = true, AutoSize = true };
    private readonly CheckBox _chkCredSsp = new() { Text = AppLanguage.L("RDP CredSSP-Delegierung erlauben (TERMSRV/*)", "Allow RDP CredSSP delegation (TERMSRV/*)"), Checked = false, AutoSize = true };
    private readonly CheckBox _chkNrpt = new() { Text = AppLanguage.L("NRPT Split-DNS-Regel aktivieren (empfohlen bei Workgroup/VPN)", "Enable NRPT Split-DNS rule (recommended for workgroup/VPN)"), Checked = false, AutoSize = true };

    private readonly Label _lblDiscoveryStatus = new() { AutoSize = true, ForeColor = Color.DimGray };
    private readonly MachineJoinInfo _joinInfo = MachineJoinInfo.Detect();
    private readonly Button _btnDiscover = new() { Text = "Auto-Discovery", AutoSize = true };
    private readonly Button _btnSave = new() { Text = AppLanguage.L("Speichern && Synchronisieren", "Save && Synchronize"), AutoSize = true };
    private readonly Button _btnCancel = new() { Text = AppLanguage.L("Abbrechen", "Cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };

    private readonly AdDiscoveryService _discovery = new();

    public AdProfile? CreatedProfile { get; private set; }
    public string? EnteredPassword { get; private set; }

    public AddProfileForm()
    {
        Text = AppLanguage.L("Fremdes Active Directory verknüpfen", "Link External Active Directory");
        Size = new Size(650, 620);
        MinimumSize = new Size(580, 570);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;

        _lblDiscoveryStatus.Text = _joinInfo.IsWorkgroup
            ? AppLanguage.L(
                $"System: {_joinInfo.DisplayLabel} — Bei Workgroup-Clients für nicht-öffentliche ADs 'Split-DNS Server' + NRPT oder 'KDC-Server' angeben.",
                $"System: {_joinInfo.DisplayLabel} — On workgroup clients, specify 'Split-DNS Servers' + NRPT or 'KDC Servers' for private ADs.")
            : AppLanguage.L("Tipp: UPN eingeben und 'Auto-Discovery' klicken.", "Tip: Enter a UPN and click 'Auto-Discovery'.");

        if (_joinInfo.IsWorkgroup)
            _chkNrpt.Checked = true;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 3,
            Padding = new Padding(14),
            AutoSize = true
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        int row = 0;
        AddRow(layout, row++, AppLanguage.L("UPN / Konto:", "UPN / Account:"), _txtUpn, _btnDiscover);
        AddRow(layout, row++, AppLanguage.L("Passwort:", "Password:"), _txtPassword);
        AddRow(layout, row++, AppLanguage.L("Anzeigename:", "Display Name:"), _txtDisplayName);
        AddRow(layout, row++, "Kerberos Realm:", _txtRealm);
        AddRow(layout, row++, AppLanguage.L("DNS-Domäne:", "DNS Domain:"), _txtDnsDomain);
        AddRow(layout, row++, "Host-Patterns:", _txtPatterns);
        AddRow(layout, row++, AppLanguage.L("KDC-Server:", "KDC Servers:"), _txtKdcs);
        AddRow(layout, row++, "KDC Proxy URL:", _txtKdcProxy);
        AddRow(layout, row++, AppLanguage.L("Split-DNS Server:", "Split-DNS Servers:"), _txtDnsServers);

        layout.Controls.Add(_chkKerberos, 1, row++);
        layout.SetColumnSpan(_chkKerberos, 2);
        layout.Controls.Add(_chkCredMan, 1, row++);
        layout.SetColumnSpan(_chkCredMan, 2);
        layout.Controls.Add(_chkBrowser, 1, row++);
        layout.SetColumnSpan(_chkBrowser, 2);
        layout.Controls.Add(_chkWinRm, 1, row++);
        layout.SetColumnSpan(_chkWinRm, 2);
        layout.Controls.Add(_chkCredSsp, 1, row++);
        layout.SetColumnSpan(_chkCredSsp, 2);
        layout.Controls.Add(_chkNrpt, 1, row++);
        layout.SetColumnSpan(_chkNrpt, 2);

        layout.Controls.Add(_lblDiscoveryStatus, 0, row++);
        layout.SetColumnSpan(_lblDiscoveryStatus, 3);

        var btnPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            AutoSize = true
        };
        btnPanel.Controls.Add(_btnCancel);
        btnPanel.Controls.Add(_btnSave);
        layout.Controls.Add(btnPanel, 0, row);
        layout.SetColumnSpan(btnPanel, 3);

        Controls.Add(layout);
        AcceptButton = _btnSave;
        CancelButton = _btnCancel;

        _btnDiscover.Click += async (_, _) => await RunDiscoveryAsync();
        _btnSave.Click += (_, _) => SaveProfile();
    }

    private static void AddRow(TableLayoutPanel layout, int row, string labelText, Control input, Control? trailing = null)
    {
        var lbl = new Label
        {
            Text = labelText,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 8, 6)
        };
        input.Dock = DockStyle.Fill;
        input.Margin = new Padding(0, 4, 6, 4);

        layout.Controls.Add(lbl, 0, row);
        layout.Controls.Add(input, 1, row);
        if (trailing is not null)
        {
            trailing.Margin = new Padding(4, 3, 0, 3);
            layout.Controls.Add(trailing, 2, row);
        }
        else
        {
            layout.SetColumnSpan(input, 2);
        }
    }

    private async Task RunDiscoveryAsync()
    {
        var input = _txtUpn.Text.Trim();
        if (string.IsNullOrWhiteSpace(input))
        {
            _lblDiscoveryStatus.ForeColor = Color.DarkRed;
            _lblDiscoveryStatus.Text = AppLanguage.L(
                "Bitte zuerst einen UPN (z. B. max@corp-b.local) eingeben.",
                "Please enter a UPN first (e.g. max@corp-b.local).");
            return;
        }

        _btnDiscover.Enabled = false;
        _lblDiscoveryStatus.ForeColor = Color.DimGray;
        _lblDiscoveryStatus.Text = AppLanguage.L(
            "Suche Kerberos/LDAP SRV-Einträge via DNS...",
            "Searching Kerberos/LDAP SRV records via DNS...");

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

            _lblDiscoveryStatus.ForeColor = res.IsAnyKdcReachable ? Color.DarkGreen : Color.DarkOrange;
            _lblDiscoveryStatus.Text = res.Success
                ? AppLanguage.L(
                    $"Gefunden: {res.KdcEndpoints.Count} KDC(s), erreichbar={res.IsAnyKdcReachable}.",
                    $"Found: {res.KdcEndpoints.Count} KDC(s), reachable={res.IsAnyKdcReachable}.")
                : AppLanguage.L(
                    $"Keine DNS-SRV-Records gefunden ({string.Join(" ", res.Diagnostics)}).",
                    $"No DNS SRV records found ({string.Join(" ", res.Diagnostics)}).");
        }
        catch (Exception ex)
        {
            _lblDiscoveryStatus.ForeColor = Color.DarkRed;
            _lblDiscoveryStatus.Text = AppLanguage.L($"Discovery-Fehler: {ex.Message}", $"Discovery error: {ex.Message}");
        }
        finally
        {
            _btnDiscover.Enabled = true;
        }
    }

    private void SaveProfile()
    {
        var upn = _txtUpn.Text.Trim();
        var password = _txtPassword.Text;

        if (string.IsNullOrWhiteSpace(upn))
        {
            MessageBox.Show(this,
                AppLanguage.L("Bitte einen UPN oder DOMAIN\\user eingeben.", "Please enter a UPN or DOMAIN\\user."),
                AppLanguage.L("Validierung", "Validation"),
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (string.IsNullOrEmpty(password))
        {
            MessageBox.Show(this,
                AppLanguage.L("Bitte das Passwort für diesen AD-Account eingeben.", "Please enter the password for this AD account."),
                AppLanguage.L("Validierung", "Validation"),
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        try
        {
            var (_, parsedDomain) = AdProfile.ParseIdentity(upn, _txtDnsDomain.Text);
            var dnsDomain = string.IsNullOrWhiteSpace(_txtDnsDomain.Text) ? parsedDomain.ToLowerInvariant() : _txtDnsDomain.Text.Trim().ToLowerInvariant();
            var realm = string.IsNullOrWhiteSpace(_txtRealm.Text) ? dnsDomain.ToUpperInvariant() : _txtRealm.Text.Trim().ToUpperInvariant();

            var patterns = SplitCsv(_txtPatterns.Text);
            if (patterns.Count == 0 && !string.IsNullOrWhiteSpace(dnsDomain))
            {
                patterns = [$"*.{dnsDomain}", dnsDomain];
            }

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
                EnableKerberosInjection = _chkKerberos.Checked,
                EnableCredentialManagerSync = _chkCredMan.Checked,
                EnableBrowserAllowlist = _chkBrowser.Checked,
                EnableZoneMap = _chkBrowser.Checked,
                EnableWinRmTrustedHosts = _chkWinRm.Checked,
                EnableCredSspDelegation = _chkCredSsp.Checked,
                EnableNrpt = _chkNrpt.Checked && SplitCsv(_txtDnsServers.Text).Count > 0
            };
            EnteredPassword = password;

            DialogResult = DialogResult.OK;
            Close();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, AppLanguage.L("Ungültige Eingabe", "Invalid Input"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static List<string> SplitCsv(string text)
        => text.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
               .Distinct(StringComparer.OrdinalIgnoreCase)
               .ToList();
}
