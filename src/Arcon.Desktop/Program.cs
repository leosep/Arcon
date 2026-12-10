using System;
using Arcon.App.Services;
using Arcon.Desktop.Platform;
using Avalonia;

namespace Arcon.Desktop;

internal static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        // The platform services the shared app needs: OS-protected local metadata (DPAPI) and the quick-unlock device
        // key + Windows Hello prompt (docs/03 §6). Both stay in the head so Arcon.App never references Windows.*.
        Arcon.App.App.LocalSecretProtector = new DpapiLocalSecretProtector();
        Arcon.App.App.Keystore = new DpapiKeystore(new AppPaths().KeystoreFile);
        Arcon.App.App.BiometricAuth = new WindowsHelloBiometricAuth();

        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<Arcon.App.App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}
