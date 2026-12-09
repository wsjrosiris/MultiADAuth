using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public sealed class MainStatusForm : Form
{
    private readonly DpapiVault _vault;
    private readonly LsaKerberosManager _lsaManager;
    private readonly Func<Task<SyncReport>> _syncCallback;
    private readonly Action<AppLanguageKind> _onLanguageChanged;

    private readonly Label _lblHeaderStatus = new() { AutoSize = true, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
    private readonly Label _lblServiceStatus = new() { AutoSize = true };
    private readonly ComboBox _cmbLanguage = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 110 };
    private readonly Label _lblLanguage = new() { AutoSize = true, Margin = new Padding(8, 5, 4, 0) };

    private readonly TabPage _tabProfiles = new();
    private readonly TabPage _tabTickets = new();
    private readonly ListView _lvProfiles = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
    private readonly ListView _lvTickets = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };

    private readonly Button _btnAdd = new() { AutoSize = true };
    private readonly Button _btnRemove = new() { AutoSize = true };
    private readonly Button _btnSync = new() { AutoSize = true };
    private readonly Button _btnTest = new() { AutoSize = true };
    private readonly Button _btnRefreshTickets = new() { AutoSize = true };
    private readonly Label _lblTestPrefix = new() { AutoSize = true, Margin = new Padding(0, 6, 4, 0) };
    private readonly TextBox _txtTestResource = new() { Width = 320 };
    private readonly Label _lblTestResult = new() { AutoSize = true, ForeColor = Color.DimGray };

    private SyncReport? _lastReport;
    private bool _suppressLangEvent;

    public MainStatusForm(
        DpapiVault vault,
        LsaKerberosManager lsaManager,
        Func<Task<SyncReport>> syncCallback,
        Action<AppLanguageKind> onLanguageChanged,
        SyncReport? initialReport)
    {
        _vault = vault;
        _lsaManager = lsaManager;
        _syncCallback = syncCallback;
        _onLanguageChanged = onLanguageChanged;
        _lastReport = initialReport;

        Size = new Size(940, 610);
        MinimumSize = new Size(780, 480);
        StartPosition = FormStartPosition.CenterScreen;

        var topContainer = new Panel { Dock = DockStyle.Top, Padding = new Padding(12, 10, 12, 6), Height = 64 };
        var topLeft = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.TopDown,
            AutoSize = true
        };
        topLeft.Controls.Add(_lblHeaderStatus);
        topLeft.Controls.Add(_lblServiceStatus);

        var topRight = new FlowLayoutPanel
        {
            Dock = DockStyle.Right,
            FlowDirection = FlowDirection.LeftToRight,
            AutoSize = true
        };
        _cmbLanguage.Items.AddRange(["Deutsch", "English"]);
        topRight.Controls.Add(_lblLanguage);
        topRight.Controls.Add(_cmbLanguage);

        topContainer.Controls.Add(topLeft);
        topContainer.Controls.Add(topRight);

        var tabs = new TabControl { Dock = DockStyle.Fill };

        for (int i = 0; i < 6; i++) _lvProfiles.Columns.Add("", 140);
        _lvProfiles.Columns[0].Width = 130;
        _lvProfiles.Columns[1].Width = 190;
        _lvProfiles.Columns[2].Width = 130;
        _lvProfiles.Columns[3].Width = 200;
        _lvProfiles.Columns[4].Width = 110;
        _lvProfiles.Columns[5].Width = 100;

        var profileActions = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        profileActions.Controls.AddRange([_btnAdd, _btnRemove, _btnSync]);

        var testBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        testBar.Controls.Add(_lblTestPrefix);
        testBar.Controls.Add(_txtTestResource);
        testBar.Controls.Add(_btnTest);
        testBar.Controls.Add(_lblTestResult);

        _tabProfiles.Controls.Add(_lvProfiles);
        _tabProfiles.Controls.Add(testBar);
        _tabProfiles.Controls.Add(profileActions);

        for (int i = 0; i < 5; i++) _lvTickets.Columns.Add("", 150);
        _lvTickets.Columns[0].Width = 170;
        _lvTickets.Columns[1].Width = 240;
        _lvTickets.Columns[2].Width = 130;
        _lvTickets.Columns[3].Width = 150;
        _lvTickets.Columns[4].Width = 150;

        var ticketActions = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        ticketActions.Controls.Add(_btnRefreshTickets);
        _tabTickets.Controls.Add(_lvTickets);
        _tabTickets.Controls.Add(ticketActions);

        tabs.TabPages.Add(_tabProfiles);
        tabs.TabPages.Add(_tabTickets);

        Controls.Add(tabs);
        Controls.Add(topContainer);

        _btnAdd.Click += async (_, _) => await AddProfileAsync();
        _btnRemove.Click += async (_, _) => await RemoveSelectedProfileAsync();
        _btnSync.Click += async (_, _) => await RunSyncAsync();
        _btnTest.Click += (_, _) => TestResourceRouting();
        _btnRefreshTickets.Click += (_, _) => RefreshTickets();
        _cmbLanguage.SelectedIndexChanged += (_, _) =>
        {
            if (_suppressLangEvent) return;
            var lang = _cmbLanguage.SelectedIndex == 0 ? AppLanguageKind.German : AppLanguageKind.English;
            _onLanguageChanged(lang);
        };

        ApplyLanguage();
        RefreshTickets();
    }

    public void ApplyLanguage()
    {
        if (InvokeRequired)
        {
            BeginInvoke(ApplyLanguage);
            return;
        }

        _suppressLangEvent = true;
        _cmbLanguage.SelectedIndex = AppLanguage.IsGerman ? 0 : 1;
        _suppressLangEvent = false;

        Text = AppLanguage.L("Multi-AD Authentication Agent", "Multi-AD Authentication Agent");
        _lblLanguage.Text = AppLanguage.L("Sprache:", "Language:");
        _lblHeaderStatus.Text = AppLanguage.L(
            $"Benutzer: {AgentPipeServer.GetCurrentUserName()}  |  Status: {MachineJoinInfo.Detect().DisplayLabel}",
            $"User: {AgentPipeServer.GetCurrentUserName()}  |  Status: {MachineJoinInfo.Detect().DisplayLabel}");

        _tabProfiles.Text = AppLanguage.L("Verknüpfte Active Directorys", "Linked Active Directories");
        _tabTickets.Text = AppLanguage.L("Kerberos Ticket-Cache (LSA)", "Kerberos Ticket Cache (LSA)");

        _lvProfiles.Columns[0].Text = AppLanguage.L("Anzeigename", "Display Name");
        _lvProfiles.Columns[1].Text = AppLanguage.L("UPN / Konto", "UPN / Account");
        _lvProfiles.Columns[2].Text = "Realm";
        _lvProfiles.Columns[3].Text = "Host-Patterns";
        _lvProfiles.Columns[4].Text = "LSA Kerberos";
        _lvProfiles.Columns[5].Text = "CredMan";

        _lvTickets.Columns[0].Text = "Client";
        _lvTickets.Columns[1].Text = "Server / SPN";
        _lvTickets.Columns[2].Text = "Realm";
        _lvTickets.Columns[3].Text = AppLanguage.L("Gültig bis (Lokal)", "Expires (Local)");
        _lvTickets.Columns[4].Text = "KDC";

        _btnAdd.Text = AppLanguage.L("AD hinzufügen...", "Add AD...");
        _btnRemove.Text = AppLanguage.L("Entfernen", "Remove");
        _btnSync.Text = AppLanguage.L("Jetzt synchronisieren", "Synchronize Now");
        _btnTest.Text = AppLanguage.L("Routing testen", "Test Routing");
        _btnRefreshTickets.Text = AppLanguage.L("Tickets aktualisieren", "Refresh Tickets");
        _lblTestPrefix.Text = AppLanguage.L("Ressource testen:", "Test Resource:");
        _txtTestResource.PlaceholderText = AppLanguage.L(
            "https://app.corp-b.local oder \\\\srv.corp-b.local\\share",
            "https://app.corp-b.local or \\\\srv.corp-b.local\\share");

        RefreshProfilesView();
    }

    public void UpdateReport(SyncReport report)
    {
        _lastReport = report;
        if (InvokeRequired)
            BeginInvoke(RefreshProfilesView);
        else
            RefreshProfilesView();
    }

    private void RefreshProfilesView()
    {
        _lblServiceStatus.Text = _lastReport is null
            ? AppLanguage.L("System-Service: Noch nicht synchronisiert", "System Service: Not synchronized yet")
            : AppLanguage.L(
                $"System-Service: {(_lastReport.ServicePolicySynced ? "OK" : "Warnung")} – {_lastReport.ServicePolicyMessage} (Stand: {_lastReport.SyncedAtUtc.LocalDateTime:HH:mm:ss})",
                $"System Service: {(_lastReport.ServicePolicySynced ? "OK" : "Warning")} – {_lastReport.ServicePolicyMessage} (Updated: {_lastReport.SyncedAtUtc.LocalDateTime:HH:mm:ss})");
        _lblServiceStatus.ForeColor = _lastReport?.ServicePolicySynced == true ? Color.DarkGreen : Color.DarkOrange;

        _lvProfiles.Items.Clear();
        var profiles = _vault.GetAllProfiles();

        foreach (var p in profiles)
        {
            var sync = _lastReport?.Profiles.FirstOrDefault(r => r.ProfileId == p.Id);
            var item = new ListViewItem(p.DisplayName) { Tag = p };
            item.SubItems.Add(p.Upn);
            item.SubItems.Add(p.Realm);
            item.SubItems.Add(string.Join(", ", p.HostPatterns));
            item.SubItems.Add(sync is null ? "-" : (sync.LsaKerberosOk ? AppLanguage.L("Aktiv", "Active") : AppLanguage.L("Fehler", "Error")));
            item.SubItems.Add(sync is null ? "-" : (sync.CredManOk ? AppLanguage.L($"{sync.CredManEntriesWritten} Ziele", $"{sync.CredManEntriesWritten} targets") : AppLanguage.L("Fehler", "Error")));
            _lvProfiles.Items.Add(item);
        }
    }

    private void RefreshTickets()
    {
        _lvTickets.Items.Clear();
        var tickets = _lsaManager.QueryTicketCache();
        foreach (var t in tickets.OrderByDescending(x => x.IsTgt).ThenBy(x => x.ServerRealm))
        {
            var item = new ListViewItem($"{t.ClientName}@{t.ClientRealm}");
            item.SubItems.Add(t.ServerName);
            item.SubItems.Add(t.ServerRealm);
            item.SubItems.Add(t.EndTimeUtc == DateTimeOffset.MinValue ? "-" : t.EndTimeUtc.LocalDateTime.ToString("yyyy-MM-dd HH:mm"));
            item.SubItems.Add(t.KdcCalled);
            _lvTickets.Items.Add(item);
        }
    }

    private async Task AddProfileAsync()
    {
        using var dlg = new AddProfileForm();
        if (dlg.ShowDialog(this) != DialogResult.OK || dlg.CreatedProfile is null)
            return;

        _vault.SaveProfile(dlg.CreatedProfile, dlg.EnteredPassword);
        await RunSyncAsync();
    }

    private async Task RemoveSelectedProfileAsync()
    {
        if (_lvProfiles.SelectedItems.Count == 0 || _lvProfiles.SelectedItems[0].Tag is not AdProfile profile)
            return;

        var confirm = MessageBox.Show(
            this,
            AppLanguage.L(
                $"Soll das AD-Profil '{profile.Upn}' ({profile.Realm}) inklusive Session-Tickets und System-Routing entfernt werden?",
                $"Remove AD profile '{profile.Upn}' ({profile.Realm}) including session tickets and system routing?"),
            AppLanguage.L("Profil entfernen", "Remove Profile"),
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);

        if (confirm != DialogResult.Yes)
            return;

        var coordinator = new MultiAdSyncCoordinator(_vault, _lsaManager);
        await coordinator.RemoveProfileCompletelyAsync(profile.Id);
        await RunSyncAsync();
    }

    private async Task RunSyncAsync()
    {
        _lastReport = await _syncCallback();
        RefreshProfilesView();
        RefreshTickets();
    }

    private void TestResourceRouting()
    {
        var input = _txtTestResource.Text.Trim();
        var match = RoutingMatcher.ResolveBestMatch(input, _vault.GetAllProfiles());
        if (match is null)
        {
            _lblTestResult.ForeColor = Color.DimGray;
            _lblTestResult.Text = AppLanguage.L(
                "Kein passendes Fremd-AD-Profil → Standard-Domäne wird genutzt.",
                "No matching external AD profile → default domain will be used.");
        }
        else
        {
            _lblTestResult.ForeColor = Color.DarkGreen;
            _lblTestResult.Text = AppLanguage.L(
                $"Treffer: {match.Profile.Upn} (Realm {match.Profile.Realm}, Pattern '{match.MatchedPattern}')",
                $"Match: {match.Profile.Upn} (Realm {match.Profile.Realm}, pattern '{match.MatchedPattern}')");
        }
    }
}
