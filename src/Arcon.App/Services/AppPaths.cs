namespace Arcon.App.Services;

/// <summary>Where Arcon keeps its non-secret files: the encrypted vault, backups and settings.</summary>
public sealed class AppPaths
{
    public AppPaths(string? root = null)
    {
        Root = root ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Arcon");
        VaultDirectory = Path.Combine(Root, "vault");
        SettingsFile = Path.Combine(Root, "settings.json");
    }

    public string Root { get; }

    public string VaultDirectory { get; }

    public string SettingsFile { get; }

    public void EnsureCreated() => Directory.CreateDirectory(VaultDirectory);
}
