using MultiAdAuth.Core.Services;

namespace MultiAdAuth.Agent;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        using var mutex = new Mutex(initiallyOwned: true, @"Local\MultiAdAuth.Agent.Singleton", out var createdNew);
        if (!createdNew)
        {
            MessageBox.Show(
                AppLanguage.L(
                    "Multi-AD Authentication Agent läuft bereits im Infobereich (System Tray).",
                    "Multi-AD Authentication Agent is already running in the system tray."),
                "Multi-AD Auth",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        ApplicationConfiguration.Initialize();
        using var context = new TrayApplicationContext();
        Application.Run(context);
    }
}
