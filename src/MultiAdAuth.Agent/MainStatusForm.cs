using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public sealed class MainStatusForm : Form
{
    private readonly DpapiVault _vault;
    private readonly LsaKerberosManager _lsaManager;
    private readonly Func<Task<SyncReport>> _syncCallback;

    private readonly Label _lblHeaderStatus = new() { AutoSize = true, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
    private readonly Label _lblServiceStatus = new() { AutoSize = true };
    private readonly ListView _lvProfiles = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
    private readonly ListView _lvTickets = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
    private readonly TextBox _txtTestResource = new() { Width = 320, PlaceholderText = "https://app.corp-b.local oder \\\\srv.corp-b.local\\share" };
    private readonly Label _lblTestResult = new() { AutoSize = true, ForeColor = Color.DimGray };

    private SyncReport? _lastReport;

    public MainStatusForm(
        DpapiVault vault,
        LsaKerberosManager lsaManager,
        Func<Task<SyncReport>> syncCallback,
        SyncReport? initialReport)
    {
        _vault = vault;
        _lsaManager = lsaManager;
        _syncCallback = syncCallback;
        _lastReport = initialReport;

        Text = "Multi-AD Authentication Agent";
        Size = new Size(920, 600);
        MinimumSize = new Size(760, 480);
        StartPosition = FormStartPosition.CenterScreen;

        var topPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            FlowDirection = FlowDirection.TopDown,
            Padding = new Padding(12, 10, 12, 6),
            AutoSize = true
        };
        _lblHeaderStatus.Text = $"Benutzer: {AgentPipeServer.GetCurrentUserName()}  |  Status: {MachineJoinInfo.Detect().DisplayLabel}";
        topPanel.Controls.Add(_lblHeaderStatus);
        topPanel.Controls.Add(_lblServiceStatus);

        var tabs = new TabControl { Dock = DockStyle.Fill };

        // Tab 1: Profiles
        var tabProfiles = new TabPage("Verknüpfte Active Directorys");
        _lvProfiles.Columns.Add("Anzeigename", 130);
        _lvProfiles.Columns.Add("UPN / Konto", 190);
        _lvProfiles.Columns.Add("Realm", 130);
        _lvProfiles.Columns.Add("Host-Patterns", 200);
        _lvProfiles.Columns.Add("LSA Kerberos", 110);
        _lvProfiles.Columns.Add("CredMan", 95);

        var profileActions = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        var btnAdd = new Button { Text = "AD hinzufügen...", AutoSize = true };
        var btnRemove = new Button { Text = "Entfernen", AutoSize = true };
        var btnSync = new Button { Text = "Jetzt synchronisieren", AutoSize = true };
        profileActions.Controls.AddRange([btnAdd, btnRemove, btnSync]);

        var testBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        var btnTest = new Button { Text = "Routing testen", AutoSize = true };
        testBar.Controls.Add(new Label { Text = "Ressource testen:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) });
        testBar.Controls.Add(_txtTestResource);
        testBar.Controls.Add(btnTest);
        testBar.Controls.Add(_lblTestResult);

        tabProfiles.Controls.Add(_lvProfiles);
        tabProfiles.Controls.Add(testBar);
        tabProfiles.Controls.Add(profileActions);

        // Tab 2: Tickets
        var tabTickets = new TabPage("Kerberos Ticket-Cache (LSA)");
        _lvTickets.Columns.Add("Client", 160);
        _lvTickets.Columns.Add("Server / SPN", 240);
        _lvTickets.Columns.Add("Realm", 130);
        _lvTickets.Columns.Add("Gültig bis (Lokal)", 140);
        _lvTickets.Columns.Add("KDC", 150);

        var ticketActions = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        var btnRefreshTickets = new Button { Text = "Tickets aktualisieren", AutoSize = true };
        ticketActions.Controls.Add(btnRefreshTickets);
        tabTickets.Controls.Add(_lvTickets);
        tabTickets.Controls.Add(ticketActions);

        tabs.TabPages.Add(tabProfiles);
        tabs.TabPages.Add(tabTickets);

        Controls.Add(tabs);
        Controls.Add(topPanel);

        btnAdd.Click += async (_, _) => await AddProfileAsync();
        btnRemove.Click += async (_, _) => await RemoveSelectedProfileAsync();
        btnSync.Click += async (_, _) => await RunSyncAsync();
        btnTest.Click += (_, _) => TestResourceRouting();
        btnRefreshTickets.Click += (_, _) => RefreshTickets();

        RefreshProfilesView();
        RefreshTickets();
    }

    public void UpdateReport(SyncReport report)
    {
        _lastReport = report;
        if (InvokeRequired)
        {
            BeginInvoke(RefreshProfilesView);
        }
        else
        {
            RefreshProfilesView();
        }
    }

    private void RefreshProfilesView()
    {
        _lblServiceStatus.Text = _lastReport is null
            ? "Service-Status: Noch nicht synchronisiert"
            : $"System-Service: {(_lastReport.ServicePolicySynced ? "OK" : "Warnung")} – {_lastReport.ServicePolicyMessage} (Stand: {_lastReport.SyncedAtUtc.LocalDateTime:HH:mm:ss})";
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
            item.SubItems.Add(sync is null ? "-" : (sync.LsaKerberosOk ? "Aktiv" : "Fehler"));
            item.SubItems.Add(sync is null ? "-" : (sync.CredManOk ? $"{sync.CredManEntriesWritten} Ziele" : "Fehler"));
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
            $"Soll das AD-Profil '{profile.Upn}' ({profile.Realm}) inklusive Session-Tickets und System-Routing entfernt werden?",
            "Profil entfernen",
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
            _lblTestResult.Text = "Kein passendes Fremd-AD-Profil → Standard-Domäne wird genutzt.";
        }
        else
        {
            _lblTestResult.ForeColor = Color.DarkGreen;
            _lblTestResult.Text = $"Treffer: {match.Profile.Upn} (Realm {match.Profile.Realm}, Pattern '{match.MatchedPattern}')";
        }
    }
}
