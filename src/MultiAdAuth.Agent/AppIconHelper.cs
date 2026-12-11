using System.IO;
using System.Reflection;
using System.Threading;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace MultiAdAuth.Agent;

internal static class AppIconHelper
{
    private static readonly Lock IconLock = new();
    private static System.Drawing.Icon? _cachedIcon;
    private static ImageSource? _cachedImageSource;

    public static System.Drawing.Icon GetAppIcon()
    {
        lock (IconLock)
        {
            if (_cachedIcon is not null)
                return _cachedIcon;

            try
            {
                using var stream = Assembly.GetExecutingAssembly()
                    .GetManifestResourceStream("MultiAdAuth.Agent.multiad.ico");
                if (stream is not null)
                {
                    _cachedIcon = new System.Drawing.Icon(stream);
                    return _cachedIcon;
                }
            }
            catch
            {
                // Fallback below
            }

            try
            {
                var exePath = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                {
                    _cachedIcon = System.Drawing.Icon.ExtractAssociatedIcon(exePath);
                    if (_cachedIcon is not null)
                        return _cachedIcon;
                }
            }
            catch
            {
                // Fallback below
            }

            _cachedIcon = System.Drawing.SystemIcons.Shield;
            return _cachedIcon;
        }
    }

    public static ImageSource? GetAppImageSource()
    {
        lock (IconLock)
        {
            if (_cachedImageSource is not null)
                return _cachedImageSource;

            try
            {
                using var stream = Assembly.GetExecutingAssembly()
                    .GetManifestResourceStream("MultiAdAuth.Agent.multiad.png");
                if (stream is not null)
                {
                    var bmp = new BitmapImage();
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = stream;
                    bmp.EndInit();
                    bmp.Freeze();
                    _cachedImageSource = bmp;
                    return _cachedImageSource;
                }
            }
            catch
            {
                // Fallback null
            }

            return null;
        }
    }
}
