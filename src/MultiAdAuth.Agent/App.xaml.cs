using System.Threading;
using System.Windows;
using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

public partial class App : Application
{
    private Mutex? _singletonMutex;
    private TrayApplicationContext? _trayContext;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ThemePalette.Apply(dark: false);

        if (e.Args.Length >= 2 && string.Equals(e.Args[0], "--capture-screenshots", StringComparison.OrdinalIgnoreCase))
        {
            var exitCode = ScreenshotExporter.ExportAll(e.Args[1]);
            Shutdown(exitCode);
            return;
        }

        _singletonMutex = new Mutex(initiallyOwned: true, @"Local\MultiAdAuth.Agent.Singleton", out var createdNew);
        if (!createdNew)
        {
            MessageBox.Show(
                AppLanguage.L(
                    "Multi-AD Authentication Agent läuft bereits im Infobereich (System Tray).",
                    "Multi-AD Authentication Agent is already running in the system tray."),
                "Multi-AD Auth",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            Shutdown(0);
            return;
        }

        _trayContext = new TrayApplicationContext();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _trayContext?.Dispose();
        _singletonMutex?.Dispose();
        base.OnExit(e);
    }
}
