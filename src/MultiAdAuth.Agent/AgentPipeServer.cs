using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Agent;

public sealed class AgentPipeServer : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly Func<AgentRequest, Task<AgentResponse>> _handler;
    private readonly CancellationTokenSource _cts = new();

    public AgentPipeServer(Func<AgentRequest, Task<AgentResponse>> handler)
    {
        _handler = handler;
    }

    public void Start()
    {
        _ = Task.Run(() => ListenLoopAsync(_cts.Token), _cts.Token);
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        var pipeName = IpcConstants.GetCurrentSessionAgentPipeName();

        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = new NamedPipeServerStream(
                    pipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                var connected = server;
                server = null;
                _ = Task.Run(() => HandleClientAsync(connected, ct), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
            finally
            {
                server?.Dispose();
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using (pipe)
        {
            try
            {
                using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line))
                    return;

                var req = JsonSerializer.Deserialize<AgentRequest>(line, JsonOptions);
                var resp = req is null
                    ? new AgentResponse { Success = false, Message = "Invalid request." }
                    : await _handler(req).ConfigureAwait(false);

                await writer.WriteLineAsync(JsonSerializer.Serialize(resp, JsonOptions).AsMemory(), ct)
                    .ConfigureAwait(false);
            }
            catch
            {
                // Ignore client disconnect
            }
        }
    }

    public static string GetCurrentUserName()
    {
        using var id = WindowsIdentity.GetCurrent();
        return id.Name;
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}
