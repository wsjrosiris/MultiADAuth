using System.Diagnostics;
using MultiAdAuth.Core.Services;
using MultiAdAuth.Service;
using MultiAdAuth.Service.Services;

const string ServiceName = "MultiAdAuthService";

if (args.Contains("--install", StringComparer.OrdinalIgnoreCase))
{
    return InstallService();
}

if (args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase))
{
    return UninstallService();
}

var runAsConsole = args.Contains("--console", StringComparer.OrdinalIgnoreCase) || Environment.UserInteractive;

var builder = Host.CreateApplicationBuilder(args);

if (!runAsConsole)
{
    builder.Services.AddWindowsService(options =>
    {
        options.ServiceName = ServiceName;
    });
}

builder.Services.AddSingleton<IRegistryStore, WindowsRegistryStore>();
builder.Services.AddSingleton<AdDiscoveryService>();
builder.Services.AddSingleton<KerberosRegistryConfigurator>();
builder.Services.AddSingleton<BrowserPolicyConfigurator>();
builder.Services.AddSingleton<NrptConfigurator>();
builder.Services.AddSingleton<WorkgroupProtocolConfigurator>();
builder.Services.AddSingleton<LockscreenRegistryConfigurator>();
builder.Services.AddSingleton<IAdAuthenticator, LdapAdAuthenticator>();
builder.Services.AddSingleton<ILocalAccountProvisioner, WindowsLocalAccountProvisioner>();
builder.Services.AddSingleton<LogonHandoffStore>();
builder.Services.AddSingleton<SystemPolicyOrchestrator>();
builder.Services.AddSingleton<PipeIpcServer>();
builder.Services.AddHostedService<ServiceWorker>();

var host = builder.Build();
host.Run();
return 0;

static int InstallService()
{
    if (!SystemPolicyOrchestrator.IsProcessElevated())
    {
        Console.Error.WriteLine("ERROR: --install must be run from an elevated (Administrator) prompt.");
        return 1;
    }

    var exePath = Environment.ProcessPath;
    if (string.IsNullOrEmpty(exePath))
    {
        Console.Error.WriteLine("ERROR: Could not determine current executable path.");
        return 1;
    }

    var createExit = RunSc($"create {ServiceName} binPath= \"\\\"{exePath}\\\"\" start= auto DisplayName= \"Multi-AD Authentication Policy Service\"");
    if (createExit != 0)
        return createExit;

    RunSc($"description {ServiceName} \"Manages Kerberos HostToRealm mappings, KDC routing, NRPT, and browser SSO allowlists for MultiAdAuth.\"");
    return RunSc($"start {ServiceName}");
}

static int UninstallService()
{
    if (!SystemPolicyOrchestrator.IsProcessElevated())
    {
        Console.Error.WriteLine("ERROR: --uninstall must be run from an elevated (Administrator) prompt.");
        return 1;
    }

    RunSc($"stop {ServiceName}");
    return RunSc($"delete {ServiceName}");
}

static int RunSc(string arguments)
{
    using var proc = Process.Start(new ProcessStartInfo
    {
        FileName = "sc.exe",
        Arguments = arguments,
        UseShellExecute = false
    });
    proc?.WaitForExit();
    return proc?.ExitCode ?? 1;
}
