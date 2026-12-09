namespace Arcon.App.ViewModels;

/// <summary>Shown when the app cannot even prepare its data folder; no vault data is involved.</summary>
public sealed class StartupErrorViewModel
{
    public StartupErrorViewModel(string message) => Message = message;

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Bound by the view.")]
    public string Title => "Arcon could not start";

    public string Message { get; }
}
