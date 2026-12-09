using MultiAdAuth.Service.Services;

namespace MultiAdAuth.Service;

public sealed class ServiceWorker : BackgroundService
{
    private readonly PipeIpcServer _pipeServer;
    private readonly ILogger<ServiceWorker> _logger;

    public ServiceWorker(PipeIpcServer pipeServer, ILogger<ServiceWorker> logger)
    {
        _pipeServer = pipeServer;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "MultiAdAuth.Service starting (Elevated={IsElevated}).",
            SystemPolicyOrchestrator.IsProcessElevated());

        await _pipeServer.RunAsync(stoppingToken).ConfigureAwait(false);
    }
}
