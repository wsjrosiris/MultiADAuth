using System.Net.NetworkInformation;
using Microsoft.Win32;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly DpapiVault _vault = new();
    private readonly LsaKerberosManager _lsaManager = new();
    private readonly CredentialManagerSync _credManSync = new();
    private readonly MultiAdSyncCoordinator _coordinator;
    private readonly AgentPipeServer _pipeServer;
    private readonly NotifyIcon _notifyIcon;
    private readonly System.Windows.Forms.Timer _refreshTimer;

    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private SyncReport? _lastReport;
    private MainStatusForm? _statusForm;
    private DateTimeOffset _lastNetworkTrigger = DateTimeOffset.MinValue;

    public TrayApplicationContext()
    {
        _coordinator = new MultiAdSyncCoordinator(_vault, _lsaManager, _credManSync);
        _pipeServer = new AgentPipeServer(HandleAgentRequestAsync);

        var menu = new ContextMenuStrip();
        menu.Items.Add("Status & AD-Konten verwalten...", null, (_, _) => ShowStatusForm());
        menu.Items.Add("Jetzt synchronisieren", null, async (_, _) => await SyncSafeAsync());
        menu.Items.Add("Session-Credentials entfernen (Pause)", null, (_, _) => PurgeSession());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Beenden", null, (_, _) => ExitApplication());

        _notifyIcon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = "Multi-AD Authentication Agent",
            ContextMenuStrip = menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => ShowStatusForm();

        SystemEvents.SessionSwitch += OnSessionSwitch;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

        _refreshTimer = new System.Windows.Forms.Timer { Interval = (int)TimeSpan.FromMinutes(15).TotalMilliseconds };
        _refreshTimer.Tick += async (_, _) => await SyncSafeAsync();
        _refreshTimer.Start();

        _pipeServer.Start();
        _ = SyncSafeAsync();
    }

    private async Task<SyncReport> SyncSafeAsync()
    {
        await _syncLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await TryClaimLogonHandoffAsync().ConfigureAwait(false);
            var report = await _coordinator.SyncAllAsync().ConfigureAwait(false);
            _lastReport = report;
            _statusForm?.UpdateReport(report);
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
                "Multi-AD Anmeldung",
                $"SSO wird automatisch für {payload.Profile.Upn} ({payload.Profile.Realm}) aktiviert.",
                ToolTipIcon.Info);
        }
    }

    private void UpdateTrayTooltip(SyncReport report)
    {
        var okCount = report.Profiles.Count(p => p.OverallSuccess);
        var total = report.Profiles.Count;
        var text = $"Multi-AD Auth: {okCount}/{total} ADs aktiv";
        _notifyIcon.Text = text.Length > 63 ? text[..63] : text;
    }

    private void ShowStatusForm()
    {
        if (_statusForm is null || _statusForm.IsDisposed)
        {
            _statusForm = new MainStatusForm(_vault, _lsaManager, SyncSafeAsync, _lastReport);
            _statusForm.Show();
        }
        else
        {
            if (_statusForm.WindowState == FormWindowState.Minimized)
                _statusForm.WindowState = FormWindowState.Normal;
            _statusForm.Activate();
        }
    }

    private void PurgeSession()
    {
        _coordinator.PurgeAllSessionCredentials();
        _notifyIcon.ShowBalloonTip(2500, "Multi-AD Auth", "Alle verwalteten Session-Tickets & CredMan-Einträge wurden entfernt.", ToolTipIcon.Info);
    }

    private void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionUnlock or SessionSwitchReason.SessionLogon or SessionSwitchReason.RemoteConnect)
        {
            _ = SyncSafeAsync();
        }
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
                return new AgentResponse
                {
                    Success = true,
                    Message = "OK",
                    Status = BuildSnapshot()
                };

            case AgentCommand.TriggerSync:
                await SyncSafeAsync().ConfigureAwait(false);
                return new AgentResponse
                {
                    Success = true,
                    Message = "Synchronization completed.",
                    Status = BuildSnapshot()
                };

            case AgentCommand.PurgeSessionCredentials:
                _coordinator.PurgeAllSessionCredentials();
                return new AgentResponse
                {
                    Success = true,
                    Message = "Session credentials purged.",
                    Status = BuildSnapshot()
                };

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
        ExitThread();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            SystemEvents.SessionSwitch -= OnSessionSwitch;
            NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
            _refreshTimer.Dispose();
            _pipeServer.Dispose();
            _notifyIcon.Dispose();
            _syncLock.Dispose();
        }
        base.Dispose(disposing);
    }
}
