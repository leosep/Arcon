using Android.App;
using Android.Content.PM;
using Avalonia;
using Avalonia.Android;

namespace Arcon.Android;

/// <summary>
/// Android entry point. The shared UI runs as a single view (no windows) and the app never asks for network or storage
/// permissions: it only ever touches its own private folder.
/// </summary>
[Activity(
    Label = "Arcón",
    Theme = "@android:style/Theme.Material.NoActionBar",
    Icon = "@mipmap/icon",
    MainLauncher = true,
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.UiMode)]
public class MainActivity : AvaloniaMainActivity<Arcon.App.App>
{
    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder) =>
        base.CustomizeAppBuilder(builder)
            .WithInterFont()
            .LogToTrace();
}
