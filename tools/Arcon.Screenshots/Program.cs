using Arcon.App;
using Arcon.App.Services;
using Arcon.App.ViewModels;
using Arcon.App.Views;
using Arcon.Core.Crypto;
using Arcon.Core.Abstractions;
using Arcon.Core.Merge;
using Arcon.Core.Models;
using Arcon.Storage;
using Avalonia;
using Avalonia.Headless;
using Avalonia.Threading;
using ArconApp = Arcon.App.App;

namespace Arcon.Screenshots;

/// <summary>
/// Produces the screenshots used by the README. The real views are rendered off-screen with the Skia backend, so the
/// images are exactly what the app draws: the vault is created, seeded, encrypted and unlocked through the normal
/// services. Nothing is mocked except the clipboard and the file dialogs.
///
/// Usage: dotnet run --project tools/Arcon.Screenshots [output directory]
/// The demo vault is written to the real application data folder (so the status bar shows a realistic path) and is
/// deleted again before the tool exits. It refuses to run when a real vault already exists there.
/// </summary>
internal static class Program
{
    // Demo master password: it only protects the throw-away vault created by this tool.
    private const string MasterPassword = "sunset-lantern-orbit-anvil-42";

    [STAThread]
    public static int Main(string[] args)
    {
        var outputDirectory = Path.GetFullPath(args.Length > 0 ? args[0] : Path.Combine("docs", "screenshots"));
        var paths = new AppPaths();
        var vaultFile = Path.Combine(paths.VaultDirectory, VaultRepository.VaultFileName);

        if (File.Exists(vaultFile))
        {
            Console.Error.WriteLine($"A real vault exists at {vaultFile}; refusing to overwrite it.");
            return 1;
        }

        Directory.CreateDirectory(outputDirectory);
        paths.EnsureCreated();

        try
        {
            BuildAvaloniaApp().SetupWithoutStarting();
            Capture(paths, outputDirectory);
            return 0;
        }
        finally
        {
            // Leave the machine as it was: the demo vault and its backups are throw-away.
            TryDelete(paths.VaultDirectory);
            TryDelete(paths.SettingsFile);
        }
    }

    private static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<ArconApp>()
            .UseSkia()
            .WithInterFont()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });

    private static void Capture(AppPaths paths, string outputDirectory)
    {
        var crypto = new BclCryptoProvider();
        var settings = new SettingsStore(paths);
        var repository = new VaultRepository(
            paths.VaultDirectory,
            crypto,
            new LocalFileStore(),
            ArconApp.LocalSecretProtector,
            SystemClock.Instance,
            settings.Current.BackupCount);

        using var shell = new MainWindowViewModel(
            new VaultService(repository, crypto),
            settings,
            new NoopClipboard(),
            new NoopDialogs(),
            new QuickUnlockService(
                paths.QuickUnlockFile,
                ArconApp.Keystore,
                ArconApp.BiometricAuth,
                SystemClock.Instance,
                SystemBootSession.Instance));

        var window = new MainWindow { Width = 1180, Height = 780 };
        window.DataContext = shell;
        window.Show();

        Run(shell.InitializeAsync());
        var setup = (SetupViewModel)shell.Current!;
        setup.MasterPassword = MasterPassword;
        setup.ConfirmPassword = MasterPassword;
        Save(window, outputDirectory, "01-setup.png");

        // Create the vault through the real command (Argon2id parameters are calibrated here, like on first run).
        Run(setup.CreateCommand.ExecuteAsync(null));
        Save(window, outputDirectory, "02-secret-key.png");

        setup.ContinueToVaultCommand.Execute(null);
        var vault = (VaultViewModel)shell.Current!;

        SeedDemoItems(shell);
        Run(shell.SaveAsync());
        shell.SetStatus("Vault saved locally: the file on disk is encrypted and nothing leaves this device.");
        vault.Refresh();
        vault.SelectedRow = vault.Items.First(row => row.Title == "GitHub");
        vault.Draft?.UpdateTotp();
        Save(window, outputDirectory, "04-vault.png");

        vault.EditCommand.Execute(null);
        vault.IsPasswordVisible = false;
        Save(window, outputDirectory, "05-editor.png");

        vault.ToggleGeneratorCommand.Execute(null);
        Save(window, outputDirectory, "06-generator.png");
        vault.ToggleGeneratorCommand.Execute(null);

        vault.OpenSettingsCommand.Execute(null);
        Save(window, outputDirectory, "07-settings.png");

        // Lock last: the unlock screen is captured with the seeded vault in place.
        shell.Lock();
        Save(window, outputDirectory, "03-unlock.png");

        window.Close();
    }

    private static void SeedDemoItems(MainWindowViewModel shell)
    {
        var vault = shell.Vault;

        Add(vault, new ItemPayload
        {
            Type = ItemType.Login,
            Title = "GitHub",
            Folder = "Work",
            Tags = { "dev", "2fa" },
            Favorite = true,
            Notes = "Personal access tokens live in the AWS item.",
            Login = new LoginFields
            {
                Username = "leo@example.com",
                Password = "Tr0ub4dor&3-correct-horse",
                Urls = { "https://github.com" },
                TotpSecret = "JBSWY3DPEHPK3PXP",
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.Login,
            Title = "Proton Mail",
            Folder = "Personal",
            Tags = { "email" },
            Login = new LoginFields
            {
                Username = "leo.martin@proton.me",
                Password = "Vh7!quiet-harbor-sunrise-91",
                Urls = { "https://mail.proton.me" },
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.Login,
            Title = "Nextcloud",
            Folder = "Work",
            Tags = { "self-hosted" },
            Favorite = true,
            Login = new LoginFields
            {
                Username = "leo",
                Password = "3Yq#bramble-kettle-north-04",
                Urls = { "https://cloud.example.net" },
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.Login,
            Title = "Steam",
            Folder = "Personal",
            Tags = { "games" },
            Login = new LoginFields
            {
                Username = "leo_plays",
                Password = "9dR$copper-lantern-tide-27",
                Urls = { "https://store.steampowered.com" },
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.Card,
            Title = "Visa Platinum",
            Folder = "Finance",
            Tags = { "banking" },
            Card = new CardFields
            {
                CardholderName = "LEO MARTIN",
                Number = "4242 4242 4242 4242",
                ExpiryMonth = "07",
                ExpiryYear = "2029",
                Cvv = "123",
                Brand = "Visa",
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.Identity,
            Title = "Passport",
            Folder = "Personal",
            Tags = { "travel" },
            Identity = new IdentityFields
            {
                FirstName = "Leo",
                LastName = "Martin",
                Email = "leo.martin@proton.me",
                Phone = "+34 600 000 000",
                City = "Valencia",
                Country = "Spain",
                PassportNumber = "PA0000000",
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.ApiKey,
            Title = "AWS production",
            Folder = "Work",
            Tags = { "aws", "infra" },
            ApiKey = new ApiKeyFields
            {
                KeyName = "AWS production",
                ClientId = "AKIAIOSFODNN7EXAMPLE",
                Secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                Endpoint = "https://console.aws.amazon.com",
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.Wifi,
            Title = "Home network",
            Folder = "Home",
            Wifi = new WifiFields
            {
                Ssid = "Casa-5G",
                Password = "Kp2!willow-anchor-meadow-66",
                Security = "WPA3",
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.SecureNote,
            Title = "Recovery codes",
            Folder = "Finance",
            Tags = { "2fa" },
            SecureNote = new SecureNoteFields
            {
                Body = "Bank — 4f2a 9c11 7b0e\nMail — 1d77 5ab3 2e90\nCloud — 8c40 6ef1 3aa2",
            },
        });

        Add(vault, new ItemPayload
        {
            Type = ItemType.SecureNote,
            Title = "Warranty info",
            Folder = "Home",
            SecureNote = new SecureNoteFields
            {
                Body = "Laptop: 3 years, bought 2025-03-14.\nRouter: 2 years, serial AX-9941.",
            },
        });
    }

    private static void Add(VaultService vault, ItemPayload payload) => vault.AddItem(payload);

    /// <summary>Runs an async operation on the UI thread while keeping the dispatcher queue moving.</summary>
    private static void Run(Task task)
    {
        var deadline = DateTime.UtcNow.AddMinutes(5);
        while (!task.IsCompleted)
        {
            Dispatcher.UIThread.RunJobs();
            if (DateTime.UtcNow > deadline) throw new TimeoutException("The operation did not finish in time.");
            Thread.Sleep(5);
        }

        task.GetAwaiter().GetResult();
        Settle();
    }

    private static void Settle()
    {
        for (var i = 0; i < 4; i++)
        {
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(15);
        }
    }

    private static void Save(MainWindow window, string outputDirectory, string fileName)
    {
        Settle();
        using var frame = window.CaptureRenderedFrame()
            ?? throw new InvalidOperationException($"Nothing was rendered for {fileName}.");
        var path = Path.Combine(outputDirectory, fileName);
        frame.Save(path);
        Console.WriteLine($"  {fileName}  {new FileInfo(path).Length / 1024} KB");
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
            else if (File.Exists(path)) File.Delete(path);
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine($"Could not remove {path}: {ex.Message}");
        }
    }
}
