namespace Arcon.Core.Tests;

/// <summary>
/// Locates files under <c>docs/qa/fixtures</c> from a test, by walking up from the test binaries to the solution root.
/// The fixtures are the ones a human imports during the manual pass (docs/08), so they live in docs/, not in tests/.
/// </summary>
internal static class QaFixtures
{
    public static string Path(string name)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(System.IO.Path.Combine(directory.FullName, "Arcon.sln")))
        {
            directory = directory.Parent;
        }

        if (directory is null)
        {
            throw new DirectoryNotFoundException($"Arcon.sln is not reachable from {AppContext.BaseDirectory}.");
        }

        var path = System.IO.Path.Combine(directory.FullName, "docs", "qa", "fixtures", name);
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"QA fixture missing: {path}", path);
        }

        return path;
    }
}
