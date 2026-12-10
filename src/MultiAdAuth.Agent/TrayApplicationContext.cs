using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;
using WinForms = System.Windows.Forms;
using Drawing = System.Drawing;

namespace MultiAdAuth.Agent;

public sealed class TrayApplicationContext : IDisposable
{
    private readonly DpapiVault _vault = new();
    private readonly LsaKerberosManager _lsaManager = new();
    private readonly CredentialManagerSync _credManSync = new();
    private readonly MultiAdSyncCoordinator _coordinator;
    private readonly AgentPipeServer _pipeServer;
    private readonly WinForms.NotifyIcon _notifyIcon;
    private readonly DispatcherTimer _refreshTimer;

    private readonly WinForms.ToolStripMenuItem _miManage = new();
    private readonly WinForms.ToolStripMenuItem _miSync = new();
    private readonly WinForms.ToolStripMenuItem _miPurge = new();
    private readonly WinForms.ToolStripMenuItem _miLangRoot = new();
    private readonly WinForms.ToolStripMenuItem _miLangDe = new("Deutsch");
    private readonly WinForms.ToolStripMenuItem _miLangEn = new("English");
    private readonly WinForms.ToolStripMenuItem _miExit = new();

    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private SyncReport? _lastReport;
    private MainWindow? _statusWindow;
    private DateTimeOffset _lastNetworkTrigger = DateTimeOffset.MinValue;

    public TrayApplicationContext()
    {
        _coordinator = new MultiAdSyncCoordinator(_vault, _lsaManager, _credManSync);
        _pipeServer = new AgentPipeServer(HandleAgentRequestAsync);

        _miManage.Font = new Drawing.Font("Segoe UI", 9.5f, Drawing.FontStyle.Bold);
        _miManage.Click += (_, _) => ShowStatusWindow();
        _miSync.Click += async (_, _) => await SyncSafeAsync();
        _miPurge.Click += (_, _) => PurgeSession();
        _miLangDe.Click += (_, _) => SwitchLanguage(AppLanguageKind.German);
        _miLangEn.Click += (_, _) => SwitchLanguage(AppLanguageKind.English);
        _miExit.Click += (_, _) => ExitApplication();

        _miLangRoot.DropDownItems.AddRange([_miLangDe, _miLangEn]);

        var menu = new WinForms.ContextMenuStrip
        {
            Renderer = new ModernTrayRenderer(),
            ShowImageMargin = false
        };
        menu.Items.Add(_miManage);
        menu.Items.Add(_miSync);
        menu.Items.Add(_miPurge);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(_miLangRoot);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(_miExit);

        _notifyIcon = new WinForms.NotifyIcon
        {
            Icon = AppIconHelper.GetAppIcon(),
            Text = "Multi-AD Authentication Agent",
            ContextMenuStrip = menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => ShowStatusWindow();

        ApplyTrayLanguage();

        SystemEvents.SessionSwitch += OnSessionSwitch;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(15) };
        _refreshTimer.Tick += async (_, _) => await SyncSafeAsync();
        _refreshTimer.Start();

        _pipeServer.Start();
        _ = SyncSafeAsync();
    }

    private void SwitchLanguage(AppLanguageKind language)
    {
        AppLanguage.SetLanguage(language);
        ApplyTrayLanguage();
        _statusWindow?.ApplyLanguage();
    }

    private void ApplyTrayLanguage()
    {
        _miManage.Text = AppLanguage.L("Dashboard & AD-Konten öffnen...", "Open Dashboard && AD Accounts...");
        _miSync.Text = AppLanguage.L("Jetzt synchronisieren", "Synchronize Now");
        _miPurge.Text = AppLanguage.L("Session-Credentials entfernen (Pause)", "Purge Session Credentials (Pause)");
        _miLangRoot.Text = AppLanguage.L("Sprache / Language", "Language / Sprache");
        _miLangDe.Checked = AppLanguage.IsGerman;
        _miLangEn.Checked = !AppLanguage.IsGerman;
        _miExit.Text = AppLanguage.L("Beenden", "Exit");

        if (_lastReport is not null)
            UpdateTrayTooltip(_lastReport);
    }

    private async Task<SyncReport> SyncSafeAsync()
    {
        await _syncLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await TryClaimLogonHandoffAsync().ConfigureAwait(false);
            var report = await _coordinator.SyncAllAsync().ConfigureAwait(false);
            _lastReport = report;
            _statusWindow?.UpdateReport(report);
            UpdateTrayTooltip(report);
            return report;
        }
        finally
        {
            _syncLock.Release();
        }
    }

    private async Task TryClaimLogonHandoffAsync()
    {
        var handoff = await IpcClient.SendServiceRequestAsync(new ServiceRequest
        {
            Command = ServiceCommand.ClaimLogonHandoff
        }).ConfigureAwait(false);

        if (handoff.Success && handoff.HandoffPayload is { } payload)
        {
            _vault.SaveProfile(payload.Profile, payload.AdPassword);
            _notifyIcon.ShowBalloonTip(
                3500,
                AppLanguage.L("Multi-AD Anmeldung", "Multi-AD Sign-in"),
                AppLanguage.L(
                    $"SSO wird automatisch für {payload.Profile.Upn} ({payload.Profile.Realm}) aktiviert.",
                    $"Activating SSO automatically for {payload.Profile.Upn} ({payload.Profile.Realm})."),
                WinForms.ToolTipIcon.Info);
        }
    }

    private void UpdateTrayTooltip(SyncReport report)
    {
        var okCount = report.Profiles.Count(p => p.OverallSuccess);
        var total = report.Profiles.Count;
        var text = AppLanguage.L(
            $"Multi-AD Auth: {okCount}/{total} ADs aktiv",
            $"Multi-AD Auth: {okCount}/{total} ADs active");
        _notifyIcon.Text = text.Length > 63 ? text[..63] : text;
    }

    private void ShowStatusWindow()
    {
        Application.Current.Dispatcher.Invoke(() =>
        {
            if (_statusWindow is null || !_statusWindow.IsLoaded)
            {
                _statusWindow = new MainWindow(
                    _vault,
                    _lsaManager,
                    SyncSafeAsync,
                    PurgeSession,
                    SwitchLanguage,
                    _lastReport);
                _statusWindow.Show();
            }
            else
            {
                if (_statusWindow.WindowState == WindowState.Minimized)
                    _statusWindow.WindowState = WindowState.Normal;
                _statusWindow.Activate();
            }
        });
    }

    private void PurgeSession()
    {
        _coordinator.PurgeAllSessionCredentials();
        _notifyIcon.ShowBalloonTip(
            2500,
            "Multi-AD Auth",
            AppLanguage.L(
                "Alle verwalteten Session-Tickets & CredMan-Einträge wurden entfernt.",
                "All managed session tickets & CredMan entries were purged."),
            WinForms.ToolTipIcon.Info);
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionUnlock or SessionSwitchReason.SessionLogon or SessionSwitchReason.RemoteConnect)
            _ = SyncSafeAsync();
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        var now = DateTimeOffset.UtcNow;
        if (now - _lastNetworkTrigger < TimeSpan.FromSeconds(3))
            return;

        _lastNetworkTrigger = now;
        _ = Task.Run(async () =>
        {
            await Task.Delay(2000).ConfigureAwait(false);
            await SyncSafeAsync().ConfigureAwait(false);
        });
    }

    private async Task<AgentResponse> HandleAgentRequestAsync(AgentRequest request)
    {
        switch (request.Command)
        {
            case AgentCommand.Ping:
                return new AgentResponse { Success = true, Message = "MultiAdAuth.Agent is running." };

            case AgentCommand.GetStatus:
                return new AgentResponse { Success = true, Message = "OK", Status = BuildSnapshot() };

            case AgentCommand.TriggerSync:
                await SyncSafeAsync().ConfigureAwait(false);
                return new AgentResponse { Success = true, Message = "Synchronization completed.", Status = BuildSnapshot() };

            case AgentCommand.PurgeSessionCredentials:
                _coordinator.PurgeAllSessionCredentials();
                return new AgentResponse { Success = true, Message = "Session credentials purged.", Status = BuildSnapshot() };

            default:
                return new AgentResponse { Success = false, Message = "Unsupported command." };
        }
    }

    private AgentStatusSnapshot BuildSnapshot() => new()
    {
        ProcessId = Environment.ProcessId,
        SessionId = System.Diagnostics.Process.GetCurrentProcess().SessionId,
        CurrentWindowsUser = AgentPipeServer.GetCurrentUserName(),
        ConfiguredProfileCount = _vault.GetAllProfiles().Count,
        LastSyncReport = _lastReport
    };

    private void ExitApplication()
    {
        _notifyIcon.Visible = false;
        Application.Current.Dispatcher.Invoke(() => Application.Current.Shutdown(0));
    }

    public void Dispose()
    {
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        _refreshTimer.Stop();
        _pipeServer.Dispose();
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _syncLock.Dispose();
    }

    private sealed class ModernTrayRenderer : WinForms.ToolStripProfessionalRenderer
    {
        public ModernTrayRenderer() : base(new ModernTrayColorTable()) { }
    }

    private sealed class ModernTrayColorTable : WinForms.ProfessionalColorTable
    {
        public override Drawing.Color MenuBorder => Drawing.Color.FromArgb(226, 232, 240);
        public override Drawing.Color ToolStripDropDownBackground => Drawing.Color.White;
        public override Drawing.Color MenuItemSelected => Drawing.Color.FromArgb(239, 246, 255);
        public override Drawing.Color MenuItemBorder => Drawing.Color.FromArgb(191, 219, 254);
        public override Drawing.Color SeparatorDark => Drawing.Color.FromArgb(226, 232, 240);
    }
}
