using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Agent;

public sealed class AgentPipeServer : IDisposable
{
    private const int MaxRequestChars = 256 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly Func<AgentRequest, Task<AgentResponse>> _handler;
    private readonly CancellationTokenSource _cts = new();
    private volatile bool _disposed;

    public AgentPipeServer(Func<AgentRequest, Task<AgentResponse>> handler)
    {
        _handler = handler;
    }

    public void Start()
    {
        var token = _cts.Token;
        _ = Task.Run(() => ListenLoopAsync(token));
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        var pipeName = IpcConstants.GetCurrentSessionAgentPipeName();

        while (!ct.IsCancellationRequested && !_disposed)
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
                _ = Task.Run(() => HandleClientAsync(connected, ct));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested || _disposed)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                try
                {
                    await Task.Delay(500, ct).ConfigureAwait(false);
                }
                catch
                {
                    break;
                }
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
                using var clientCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                clientCts.CancelAfter(TimeSpan.FromSeconds(10));

                using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

                var line = await ReadBoundedLineAsync(reader, MaxRequestChars, clientCts.Token).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line))
                    return;

                var req = JsonSerializer.Deserialize<AgentRequest>(line, JsonOptions);
                var resp = req is null
                    ? new AgentResponse { Success = false, Message = "Invalid request." }
                    : await _handler(req).ConfigureAwait(false);

                await writer.WriteLineAsync(JsonSerializer.Serialize(resp, JsonOptions).AsMemory(), clientCts.Token)
                    .ConfigureAwait(false);
            }
            catch
            {
                // Ignore client disconnect, timeout, or shutdown cancellation
            }
        }
    }

    private static async Task<string?> ReadBoundedLineAsync(StreamReader reader, int maxChars, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var buf = new char[2048];
        while (true)
        {
            var read = await reader.ReadAsync(buf.AsMemory(), ct).ConfigureAwait(false);
            if (read == 0)
                return sb.Length > 0 ? sb.ToString() : null;

            for (int i = 0; i < read; i++)
            {
                if (buf[i] == '\n')
                    return sb.ToString().TrimEnd('\r');

                sb.Append(buf[i]);
                if (sb.Length > maxChars)
                    throw new InvalidDataException("Agent IPC request exceeded maximum allowed size.");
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
        if (_disposed)
            return;

        _disposed = true;
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
    }
}
