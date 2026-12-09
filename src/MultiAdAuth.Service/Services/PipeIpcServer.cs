using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Service.Services;

public sealed class PipeIpcServer
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly SystemPolicyOrchestrator _orchestrator;
    private readonly ILogger<PipeIpcServer> _logger;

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

                // Handle client connection concurrently so multiple users/CLI calls never block
                var connectedPipe = server;
                server = null;
                _ = Task.Run(() => HandleClientAsync(connectedPipe, stoppingToken), stoppingToken);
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
            try
            {
                using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

                var line = await reader.ReadLineAsync(stoppingToken).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line))
                    return;

                string callerIdentity = string.Empty;
                bool callerIsPrivileged = false;
                try
                {
                    pipe.RunAsClient(() =>
                    {
                        using var id = WindowsIdentity.GetCurrent();
                        callerIdentity = id.Name;
                        var principal = new WindowsPrincipal(id);
                        callerIsPrivileged = id.IsSystem || principal.IsInRole(WindowsBuiltInRole.Administrator);
                    });
                }
                catch
                {
                    callerIdentity = pipe.GetImpersonationUserName();
                }

                var request = JsonSerializer.Deserialize<ServiceRequest>(line, JsonOptions);
                var response = request is null
                    ? new ServiceResponse { Success = false, Message = "Invalid JSON request." }
                    : await _orchestrator.HandleRequestAsync(request, callerIdentity, callerIsPrivileged, stoppingToken).ConfigureAwait(false);

                _logger.LogInformation("Handled IPC command {Command}: Success={Success} ({Message})",
                    request?.Command, response.Success, response.Message);

                var json = JsonSerializer.Serialize(response, JsonOptions);
                await writer.WriteLineAsync(json.AsMemory(), stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error processing IPC client request.");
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
