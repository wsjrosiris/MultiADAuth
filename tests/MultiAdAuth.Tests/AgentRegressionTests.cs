using System.Windows;
using MultiAdAuth.Agent;
using MultiAdAuth.Core.Models;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Tests;

public sealed class AgentRegressionTests
{
    [Fact]
    public async Task AgentPipeServer_HandlesPingAndStatusCommands()
    {
        using var server = new AgentPipeServer(req => Task.FromResult(new AgentResponse
        {
            Success = true,
            Message = $"Handled {req.Command}",
            Status = new AgentStatusSnapshot
            {
                ProcessId = Environment.ProcessId,
                ConfiguredProfileCount = 2
            }
        }));
        server.Start();

        await Task.Delay(100);
        var ping = await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.Ping }, timeoutMs: 2000);
        Assert.True(ping.Success);
        Assert.Contains("Ping", ping.Message);

        var status = await IpcClient.SendAgentRequestAsync(new AgentRequest { Command = AgentCommand.GetStatus }, timeoutMs: 2000);
        Assert.True(status.Success);
        Assert.NotNull(status.Status);
        Assert.Equal(2, status.Status.ConfiguredProfileCount);
    }

    [Fact]
    public async Task ThemePalette_AppliesLightAndDarkWithoutErrors()
    {
        var tcs = new TaskCompletionSource<bool>();
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current is null)
                    _ = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };

                ThemePalette.Apply(dark: false);
                Assert.False(ThemePalette.IsDark);

                ThemePalette.Apply(dark: true);
                Assert.True(ThemePalette.IsDark);

                ThemePalette.Apply(dark: false);
                Assert.False(ThemePalette.IsDark);
                tcs.SetResult(true);
            }
            catch (Exception ex)
            {
                tcs.SetException(ex);
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(await tcs.Task);
    }
}
