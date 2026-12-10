using Arcon.App.Localization;

namespace Arcon.App.ViewModels;

/// <summary>
/// Shown when the app cannot even prepare its data folder; no vault data is involved. It is only ever created once
/// for a fatal startup, so it reads the localized title directly instead of listening for culture changes.
/// </summary>
public sealed class StartupErrorViewModel
{
    public StartupErrorViewModel(string message) => Message = message;

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Bound by the view.")]
    public string Title => Localizer.Instance[LocalizationKeys.Startup_Title];

    public string Message { get; }
}
