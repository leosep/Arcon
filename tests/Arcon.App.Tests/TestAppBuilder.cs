using Arcon.App;
using Avalonia;
using Avalonia.Headless;

[assembly: AvaloniaTestApplication(typeof(Arcon.App.Tests.TestAppBuilder))]

namespace Arcon.App.Tests;

/// <summary>Headless Avalonia host so view models and XAML can be exercised in CI without a desktop.</summary>
public static class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = true });
}
