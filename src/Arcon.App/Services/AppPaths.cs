namespace Arcon.App.Services;

/// <summary>Where Arcon keeps its non-secret files: the encrypted vault, backups and settings.</summary>
public sealed class AppPaths
{
    /// <summary>
    /// Environment variable that redirects the data root. Used by manual QA, the smoke script and portable runs so a
    /// test build never touches the user's real vault. It carries no secret and only changes where the app writes.
    /// </summary>
    public const string HomeVariable = "ARCON_HOME";

    public AppPaths(string? root = null)
    {
        Root = root ?? DefaultRoot();
        VaultDirectory = Path.Combine(Root, "vault");
        SettingsFile = Path.Combine(Root, "settings.json");
        KeystoreFile = Path.Combine(Root, "device-key.dat");
        QuickUnlockFile = Path.Combine(VaultDirectory, "quick-unlock.json");
    }

    public string Root { get; }

    public string VaultDirectory { get; }

    public string SettingsFile { get; }

    /// <summary>Where the platform keystore keeps its device key (DPAPI-protected on Windows). Never a plain key.</summary>
    public string KeystoreFile { get; }

    /// <summary>Quick-unlock policy state plus the wrapped Vault Key (ciphertext only), next to the vault.</summary>
    public string QuickUnlockFile { get; }

    public void EnsureCreated() => Directory.CreateDirectory(VaultDirectory);

    /// <summary>
    /// <c>%APPDATA%\Arcon</c> unless <see cref="HomeVariable"/> points somewhere else. A value that is not a valid path
    /// is ignored on purpose: a broken environment variable must never move (or lose) the vault.
    /// </summary>
    private static string DefaultRoot()
    {
        var overridden = Environment.GetEnvironmentVariable(HomeVariable);
        if (!string.IsNullOrWhiteSpace(overridden))
        {
            try
            {
                return Path.GetFullPath(overridden);
            }
            catch (ArgumentException)
            {
                // Fall through to the default location.
            }
            catch (NotSupportedException)
            {
                // Fall through to the default location.
            }
            catch (PathTooLongException)
            {
                // Fall through to the default location.
            }
        }

        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Arcon");
    }
}
