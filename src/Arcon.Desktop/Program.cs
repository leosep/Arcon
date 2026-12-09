using System;
using Arcon.Desktop.Platform;
using Avalonia;

namespace Arcon.Desktop;

internal static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        // The only platform service the shared app needs: OS-protected local metadata (DPAPI on Windows).
        Arcon.App.App.LocalSecretProtector = new DpapiLocalSecretProtector();
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<Arcon.App.App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}
