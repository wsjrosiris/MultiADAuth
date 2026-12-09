using System.IO.Pipes;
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
                cancellationToken).ConfigureAwait(false);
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
                cancellationToken).ConfigureAwait(false);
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

    private static async Task<TResponse> SendAsync<TRequest, TResponse>(
        string pipeName,
        TRequest request,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        await using var client = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous);

        await client.ConnectAsync(timeoutMs, cancellationToken).ConfigureAwait(false);

        using var writer = new StreamWriter(client, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(client, Encoding.UTF8, leaveOpen: true);

        var payload = JsonSerializer.Serialize(request, JsonOptions);
        await writer.WriteLineAsync(payload.AsMemory(), cancellationToken).ConfigureAwait(false);

        var line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(line))
            throw new InvalidOperationException("Received empty IPC response.");

        return JsonSerializer.Deserialize<TResponse>(line, JsonOptions)
            ?? throw new InvalidOperationException("Failed to deserialize IPC response.");
    }
}
