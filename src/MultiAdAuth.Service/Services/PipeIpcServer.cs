using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

public sealed class PipeIpcServer
{
    private const int MaxRequestChars = 1024 * 1024; // 1 MB bounded IPC payload
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly SystemPolicyOrchestrator _orchestrator;
    private readonly ILogger<PipeIpcServer> _logger;
    private readonly SemaphoreSlim _concurrencyGate = new(32, 32);

    public PipeIpcServer(SystemPolicyOrchestrator orchestrator, ILogger<PipeIpcServer> logger)
    {
        _orchestrator = orchestrator;
        _logger = logger;
    }

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        var security = CreatePipeSecurity();
        _logger.LogInformation("Listening on Named Pipe '{PipeName}'...", IpcConstants.ServicePipeName);

        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = NamedPipeServerStreamAcl.Create(
                    IpcConstants.ServicePipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 65536,
                    outBufferSize: 65536,
                    security);

                await server.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
                await _concurrencyGate.WaitAsync(stoppingToken).ConfigureAwait(false);

                var connectedPipe = server;
                server = null;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await HandleClientAsync(connectedPipe, stoppingToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        _concurrencyGate.Release();
                    }
                });
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error accepting Named Pipe connection.");
                await Task.Delay(500, stoppingToken).ConfigureAwait(false);
            }
            finally
            {
                server?.Dispose();
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        await using (pipe)
        {
            using var clientCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            clientCts.CancelAfter(TimeSpan.FromSeconds(35));

            try
            {
                using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

                var line = await ReadBoundedLineAsync(reader, MaxRequestChars, clientCts.Token).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line))
                    return;

                string callerIdentity = string.Empty;
                string? callerSid = null;
                bool callerIsPrivileged = false;
                try
                {
                    pipe.RunAsClient(() =>
                    {
                        using var id = WindowsIdentity.GetCurrent();
                        callerIdentity = id.Name;
                        callerSid = id.User?.Value;
                        var principal = new WindowsPrincipal(id);
                        callerIsPrivileged = id.IsSystem || principal.IsInRole(WindowsBuiltInRole.Administrator);
                    });
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to impersonate IPC caller.");
                    callerIdentity = string.Empty;
                    callerSid = null;
                    callerIsPrivileged = false;
                }

                var request = JsonSerializer.Deserialize<ServiceRequest>(line, JsonOptions);
                var response = request is null
                    ? new ServiceResponse { Success = false, Message = "Invalid JSON request." }
                    : await _orchestrator.HandleRequestAsync(request, callerIdentity, callerIsPrivileged, clientCts.Token, callerSid).ConfigureAwait(false);

                _logger.LogInformation("Handled IPC command {Command}: Success={Success} ({Message})",
                    request?.Command, response.Success, response.Message);

                var json = JsonSerializer.Serialize(response, JsonOptions);
                await writer.WriteLineAsync(json.AsMemory(), clientCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
            }
            catch (InvalidDataException ex)
            {
                _logger.LogWarning(ex, "Rejected oversized IPC request.");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error processing IPC client request.");
            }
        }
    }

    private static async Task<string?> ReadBoundedLineAsync(StreamReader reader, int maxChars, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var buf = new char[4096];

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
                    throw new InvalidDataException($"IPC payload exceeded {maxChars} characters.");
            }
        }
    }

    private static PipeSecurity CreatePipeSecurity()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        return security;
    }
}
