using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using MultiAdAuth.Core.Models;

namespace MultiAdAuth.Core.Services;

/// <summary>
/// Named Pipe client for communicating with MultiAdAuth.Service and the running User Agent.
/// </summary>
public static class IpcClient
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static async Task<ServiceResponse> SendServiceRequestAsync(
        ServiceRequest request,
        int timeoutMs = 4000,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return await SendAsync<ServiceRequest, ServiceResponse>(
                IpcConstants.ServicePipeName,
                request,
                timeoutMs,
                requirePrivilegedServer: true,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TimeoutException)
        {
            return new ServiceResponse
            {
                Success = false,
                Message = "MultiAdAuth.Service did not respond in time (is the Windows Service running?)."
            };
        }
        catch (Exception ex)
        {
            return new ServiceResponse
            {
                Success = false,
                Message = $"Could not connect to MultiAdAuth.Service: {ex.Message}"
            };
        }
    }

    public static async Task<AgentResponse> SendAgentRequestAsync(
        AgentRequest request,
        int timeoutMs = 3000,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return await SendAsync<AgentRequest, AgentResponse>(
                IpcConstants.GetCurrentSessionAgentPipeName(),
                request,
                timeoutMs,
                requirePrivilegedServer: false,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TimeoutException)
        {
            return new AgentResponse
            {
                Success = false,
                Message = "MultiAdAuth.Agent did not respond in time."
            };
        }
        catch (Exception ex)
        {
            return new AgentResponse
            {
                Success = false,
                Message = $"MultiAdAuth.Agent is not running in this session: {ex.Message}"
            };
        }
    }

    public static async Task<TResponse> SendAsync<TRequest, TResponse>(
        string pipeName,
        TRequest request,
        int timeoutMs,
        bool requirePrivilegedServer,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (timeoutMs > 0)
            timeoutCts.CancelAfter(timeoutMs);

        await using var client = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await client.ConnectAsync(timeoutCts.Token).ConfigureAwait(false);

            if (requirePrivilegedServer)
                VerifyServicePipeServerIdentity(client);

            using var writer = new StreamWriter(client, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);

            var payload = JsonSerializer.Serialize(request, JsonOptions);
            await writer.WriteLineAsync(payload.AsMemory(), timeoutCts.Token).ConfigureAwait(false);

            var line = await reader.ReadLineAsync(timeoutCts.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line))
                throw new InvalidOperationException("Received empty IPC response.");

            return JsonSerializer.Deserialize<TResponse>(line, JsonOptions)
                ?? throw new InvalidOperationException("Failed to deserialize IPC response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw new TimeoutException($"IPC request to '{pipeName}' timed out after {timeoutMs} ms.");
        }
    }

    private static void VerifyServicePipeServerIdentity(NamedPipeClientStream client)
    {
        var pipeSec = client.GetAccessControl();
        var owner = pipeSec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        if (owner is null || (!owner.Equals(systemSid) && !owner.Equals(adminsSid)))
        {
            throw new UnauthorizedAccessException(
                $"Untrusted pipe server owner '{owner?.Value ?? "<null>"}' on '{IpcConstants.ServicePipeName}'.");
        }
    }
}
