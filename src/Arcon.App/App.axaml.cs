using Arcon.App.Localization;
using Arcon.App.Services;
using Arcon.App.ViewModels;
using Arcon.App.Views;
using Arcon.Core.Abstractions;
using Arcon.Core.Crypto;
using Arcon.Core.Merge;
using Arcon.Storage;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;

namespace Arcon.App;

/// <summary>
/// Application entry point and composition root (docs/01 §7). Platform heads only provide the OS services
/// that cannot live here: the local secret protector (DPAPI/Keystore) and the lifetime specifics.
/// </summary>
public partial class App : Application
{
    /// <summary>Set by the platform head before the app starts.</summary>
    public static ILocalSecretProtector LocalSecretProtector { get; set; } = new NullLocalSecretProtector();

    /// <summary>Device-key holder for quick unlock (DPAPI/Keystore/Keychain); null implementation = feature off.</summary>
    public static IKeystore Keystore { get; set; } = new NullKeystore();

    /// <summary>OS presence check for quick unlock (Windows Hello, BiometricPrompt, LocalAuthentication).</summary>
    public static IBiometricAuth BiometricAuth { get; set; } = new NullBiometricAuth();

    public MainWindowViewModel? Shell { get; private set; }

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        // A usable default before the first view exists; the saved choice is applied in CreateShell.
        Localizer.Instance.SetCulture(Localizer.DetectDefaultCulture());

        switch (ApplicationLifetime)
        {
            case IClassicDesktopStyleApplicationLifetime desktop:
                StartDesktop(desktop);
                break;

            // Android and iOS host the shared shell as a single view (no windows on mobile).
            case ISingleViewApplicationLifetime singleView:
                StartSingleView(singleView);
                break;
        }

        base.OnFrameworkInitializationCompleted();
    }

    private void StartDesktop(IClassicDesktopStyleApplicationLifetime desktop)
    {
        var window = new MainWindow();

        try
        {
            Shell = CreateShell(() => window);
            window.DataContext = Shell;
            window.Opened += async (_, _) => await Shell.InitializeAsync().ConfigureAwait(true);
            desktop.ShutdownRequested += (_, _) => Shell?.Dispose();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            window.DataContext = new StartupErrorViewModel(
                Localizer.Instance.Format(LocalizationKeys.Startup_DataFolderError, ex.Message));
        }

        desktop.MainWindow = window;
    }

    private void StartSingleView(ISingleViewApplicationLifetime singleView)
    {
        var view = new MainView();
        var initialized = false;

        try
        {
            Shell = CreateShell(() => TopLevel.GetTopLevel(view));
            view.DataContext = Shell;
            view.AttachedToVisualTree += async (_, _) =>
            {
                if (initialized || Shell is null) return;
                initialized = true;
                await Shell.InitializeAsync().ConfigureAwait(true);
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            view.DataContext = new StartupErrorViewModel(
                Localizer.Instance.Format(LocalizationKeys.Startup_DataFolderError, ex.Message));
        }

        singleView.MainView = view;
    }

    private static MainWindowViewModel CreateShell(Func<TopLevel?> topLevel)
    {
        var paths = new AppPaths();
        paths.EnsureCreated();

        var settings = new SettingsStore(paths);

        // Apply the saved language (or the OS language) before any screen is created.
        Localizer.Instance.SetCulture(settings.Current.Culture ?? Localizer.DetectDefaultCulture());

        var crypto = new BclCryptoProvider();
        var repository = new VaultRepository(
            paths.VaultDirectory,
            crypto,
            new LocalFileStore(),
            LocalSecretProtector,
            SystemClock.Instance,
            settings.Current.BackupCount);

        var quickUnlock = new QuickUnlockService(
            paths.QuickUnlockFile,
            Keystore,
            BiometricAuth,
            SystemClock.Instance,
            SystemBootSession.Instance);

        return new MainWindowViewModel(
            new VaultService(repository, crypto),
            settings,
            new AvaloniaClipboardService(topLevel),
            new AvaloniaFileDialogService { TopLevelProvider = topLevel },
            quickUnlock);
    }
}
