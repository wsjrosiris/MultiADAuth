using System.Net.NetworkInformation;
using System.Threading;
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
    private readonly WinForms.ContextMenuStrip _trayMenu;
    private readonly Drawing.Font _manageFont;
    private readonly DispatcherTimer _refreshTimer;

    private readonly WinForms.ToolStripMenuItem _miManage = new();
    private readonly WinForms.ToolStripMenuItem _miSync = new();
    private readonly WinForms.ToolStripMenuItem _miPurge = new();
    private readonly WinForms.ToolStripMenuItem _miLangRoot = new();
    private readonly WinForms.ToolStripMenuItem _miLangDe = new("Deutsch");
    private readonly WinForms.ToolStripMenuItem _miLangEn = new("English");
    private readonly WinForms.ToolStripMenuItem _miExit = new();

    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly Lock _networkTriggerLock = new();

    private SyncReport? _lastReport;
    private MainWindow? _statusWindow;
    private DateTimeOffset _lastNetworkTrigger = DateTimeOffset.MinValue;
    private volatile bool _disposed;

    public TrayApplicationContext()
    {
        _coordinator = new MultiAdSyncCoordinator(_vault, _lsaManager, _credManSync);
        _pipeServer = new AgentPipeServer(HandleAgentRequestAsync);

        _manageFont = new Drawing.Font("Segoe UI", 9.5f, Drawing.FontStyle.Bold);
        _miManage.Font = _manageFont;
        _miManage.Click += (_, _) => ShowStatusWindow();
        _miSync.Click += async (_, _) => await RunBackgroundSyncAsync();
        _miPurge.Click += (_, _) => PurgeSession();
        _miLangDe.Click += (_, _) => SwitchLanguage(AppLanguageKind.German);
        _miLangEn.Click += (_, _) => SwitchLanguage(AppLanguageKind.English);
        _miExit.Click += (_, _) => ExitApplication();

        _miLangRoot.DropDownItems.AddRange([_miLangDe, _miLangEn]);

        _trayMenu = new WinForms.ContextMenuStrip
        {
            Renderer = new ModernTrayRenderer(),
            ShowImageMargin = false
        };
        _trayMenu.Items.Add(_miManage);
        _trayMenu.Items.Add(_miSync);
        _trayMenu.Items.Add(_miPurge);
        _trayMenu.Items.Add(new WinForms.ToolStripSeparator());
        _trayMenu.Items.Add(_miLangRoot);
        _trayMenu.Items.Add(new WinForms.ToolStripSeparator());
        _trayMenu.Items.Add(_miExit);

        _notifyIcon = new WinForms.NotifyIcon
        {
            Icon = AppIconHelper.GetAppIcon(),
            Text = "Multi-AD Authentication Agent",
            ContextMenuStrip = _trayMenu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => ShowStatusWindow();

        ApplyTrayLanguage();

        SystemEvents.SessionSwitch += OnSessionSwitch;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(15) };
        _refreshTimer.Tick += async (_, _) => await RunBackgroundSyncAsync();
        _refreshTimer.Start();

        _pipeServer.Start();
        _ = RunBackgroundSyncAsync();
    }

    private void SwitchLanguage(AppLanguageKind language)
    {
        AppLanguage.SetLanguage(language);
        ApplyTrayLanguage();
        RunOnUiThread(() =>
        {
            if (_statusWindow is { IsLoaded: true })
                _statusWindow.ApplyLanguage();
        });
    }

    private void ApplyTrayLanguage()
    {
        RunOnUiThread(() =>
        {
            _miManage.Text = AppLanguage.L("Dashboard && AD-Konten öffnen...", "Open Dashboard && AD Accounts...");
            _miSync.Text = AppLanguage.L("Jetzt synchronisieren", "Synchronize Now");
            _miPurge.Text = AppLanguage.L("Session-Credentials entfernen (Pause)", "Purge Session Credentials (Pause)");
            _miLangRoot.Text = AppLanguage.L("Sprache / Language", "Language / Sprache");
            _miLangDe.Checked = AppLanguage.IsGerman;
            _miLangEn.Checked = !AppLanguage.IsGerman;
            _miExit.Text = AppLanguage.L("Beenden", "Exit");

            var report = Volatile.Read(ref _lastReport);
            if (report is not null)
                UpdateTrayTooltipUi(report);
        });
    }

    private async Task RunBackgroundSyncAsync()
    {
        if (_disposed)
            return;

        try
        {
            await SyncSafeAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Shutdown in progress
        }
        catch (Exception ex)
        {
            ShowBalloonSafe(
                AppLanguage.L("Multi-AD Synchronisationsfehler", "Multi-AD Sync Error"),
                ex.Message,
                WinForms.ToolTipIcon.Warning);
        }
    }

    private async Task<SyncReport> SyncSafeAsync()
    {
        if (_disposed)
            throw new OperationCanceledException();

        var ct = _shutdownCts.Token;
        await _syncLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await TryClaimLogonHandoffAsync(ct).ConfigureAwait(false);
            var report = await _coordinator.SyncAllAsync(ct).ConfigureAwait(false);
            Volatile.Write(ref _lastReport, report);

            RunOnUiThread(() =>
            {
                if (_statusWindow is { IsLoaded: true })
                    _statusWindow.UpdateReport(report);
                UpdateTrayTooltipUi(report);
            });

            return report;
        }
        finally
        {
            if (!_disposed)
                _syncLock.Release();
        }
    }

    private async Task<(bool Removed, string Message, SyncReport? UpdatedReport)> RemoveProfileSafeAsync(Guid profileId)
    {
        if (_disposed)
            return (false, "Shutting down.", Volatile.Read(ref _lastReport));

        var ct = _shutdownCts.Token;
        await _syncLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var (removed, msg) = await _coordinator.RemoveProfileCompletelyAsync(profileId, ct).ConfigureAwait(false);
            var existing = Volatile.Read(ref _lastReport);
            if (removed && existing is not null)
            {
                existing = new SyncReport
                {
                    SyncedAtUtc = DateTimeOffset.UtcNow,
                    ServicePolicySynced = !msg.Contains("Service note:", StringComparison.OrdinalIgnoreCase),
                    ServicePolicyMessage = msg,
                    Profiles = existing.Profiles.Where(p => p.ProfileId != profileId).ToList()
                };
                Volatile.Write(ref _lastReport, existing);
            }

            RunOnUiThread(() =>
            {
                if (_statusWindow is { IsLoaded: true } && existing is not null)
                    _statusWindow.UpdateReport(existing);
                if (existing is not null)
                    UpdateTrayTooltipUi(existing);
            });

            return (removed, msg, existing);
        }
        finally
        {
            if (!_disposed)
                _syncLock.Release();
        }
    }

    private async Task TryClaimLogonHandoffAsync(CancellationToken ct)
    {
        var handoff = await IpcClient.SendServiceRequestAsync(new ServiceRequest
        {
            Command = ServiceCommand.ClaimLogonHandoff
        }, timeoutMs: 1200, cancellationToken: ct).ConfigureAwait(false);

        if (handoff.Success && handoff.HandoffPayload is { } payload)
        {
            _vault.SaveProfile(payload.Profile, payload.AdPassword);
            ShowBalloonSafe(
                AppLanguage.L("Multi-AD Anmeldung", "Multi-AD Sign-in"),
                AppLanguage.L(
                    $"SSO wird automatisch für {payload.Profile.Upn} ({payload.Profile.Realm}) aktiviert.",
                    $"Activating SSO automatically for {payload.Profile.Upn} ({payload.Profile.Realm})."),
                WinForms.ToolTipIcon.Info);
        }
    }

    private void UpdateTrayTooltipUi(SyncReport report)
    {
        if (_disposed)
            return;

        var okCount = report.Profiles.Count(p => p.OverallSuccess);
        var total = report.Profiles.Count;
        var text = AppLanguage.L(
            $"Multi-AD Auth: {okCount}/{total} ADs aktiv",
            $"Multi-AD Auth: {okCount}/{total} ADs active");
        _notifyIcon.Text = text.Length > 63 ? text[..63] : text;
    }

    private void ShowBalloonSafe(string title, string text, WinForms.ToolTipIcon icon)
    {
        RunOnUiThread(() =>
        {
            if (!_disposed && _notifyIcon.Visible)
                _notifyIcon.ShowBalloonTip(3000, title, text, icon);
        });
    }

    private void ShowStatusWindow()
    {
        RunOnUiThread(() =>
        {
            if (_disposed)
                return;

            if (_statusWindow is null || !_statusWindow.IsLoaded)
            {
                _statusWindow = new MainWindow(
                    _vault,
                    _lsaManager,
                    SyncSafeAsync,
                    RemoveProfileSafeAsync,
                    PurgeSession,
                    SwitchLanguage,
                    Volatile.Read(ref _lastReport));
                _statusWindow.Closed += (_, _) => _statusWindow = null;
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
        ShowBalloonSafe(
            "Multi-AD Auth",
            AppLanguage.L(
                "Alle verwalteten Session-Tickets & CredMan-Einträge wurden entfernt.",
                "All managed session tickets & CredMan entries were purged."),
            WinForms.ToolTipIcon.Info);
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionUnlock or SessionSwitchReason.SessionLogon or SessionSwitchReason.RemoteConnect)
            _ = RunBackgroundSyncAsync();
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        lock (_networkTriggerLock)
        {
            var now = DateTimeOffset.UtcNow;
            if (now - _lastNetworkTrigger < TimeSpan.FromSeconds(3))
                return;
            _lastNetworkTrigger = now;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(2000, _shutdownCts.Token).ConfigureAwait(false);
                await RunBackgroundSyncAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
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
        LastSyncReport = Volatile.Read(ref _lastReport)
    };

    private static void RunOnUiThread(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.HasShutdownStarted || dispatcher.HasShutdownFinished)
            return;

        if (dispatcher.CheckAccess())
            action();
        else
            dispatcher.BeginInvoke(action);
    }

    private void ExitApplication()
    {
        _notifyIcon.Visible = false;
        RunOnUiThread(() => Application.Current?.Shutdown(0));
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        try { _shutdownCts.Cancel(); } catch { }
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        _refreshTimer.Stop();
        _pipeServer.Dispose();

        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _trayMenu.Dispose();
        _manageFont.Dispose();
    }

    private sealed class ModernTrayRenderer : WinForms.ToolStripProfessionalRenderer
    {
        public ModernTrayRenderer() : base(new ModernTrayColorTable()) { }
    }

    private sealed class ModernTrayColorTable : WinForms.ProfessionalColorTable
    {
        public override Drawing.Color MenuBorder => ThemePalette.IsDark
            ? Drawing.Color.FromArgb(38, 51, 77)
            : Drawing.Color.FromArgb(226, 232, 240);

        public override Drawing.Color ToolStripDropDownBackground => ThemePalette.IsDark
            ? Drawing.Color.FromArgb(22, 32, 51)
            : Drawing.Color.White;

        public override Drawing.Color MenuItemSelected => ThemePalette.IsDark
            ? Drawing.Color.FromArgb(30, 41, 59)
            : Drawing.Color.FromArgb(239, 246, 255);

        public override Drawing.Color MenuItemBorder => ThemePalette.IsDark
            ? Drawing.Color.FromArgb(59, 130, 246)
            : Drawing.Color.FromArgb(191, 219, 254);

        public override Drawing.Color SeparatorDark => ThemePalette.IsDark
            ? Drawing.Color.FromArgb(38, 51, 77)
            : Drawing.Color.FromArgb(226, 232, 240);
    }
}
