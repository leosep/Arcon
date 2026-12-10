using System.ComponentModel;
using Arcon.App.Localization;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Arcon.App.ViewModels;

/// <summary>
/// Base for view models that cache localized text. It listens to <see cref="Localizer"/> and re-raises the
/// properties that hold text when the language changes, so switching language in Settings never leaves a stale
/// English label on screen. View models that can be discarded must call
/// <see cref="StopListeningForCultureChanges"/> (usually from <c>Dispose</c>) so the singleton never keeps a
/// discarded screen — and the decrypted values it holds — alive.
/// </summary>
public abstract class LocalizedObservableObject : ObservableObject
{
    protected LocalizedObservableObject()
    {
        Localizer.Instance.PropertyChanged += OnLocalizerPropertyChanged;
    }

    protected static Localizer Loc => Localizer.Instance;

    /// <summary>Called after the language changed; derived types re-raise their text properties.</summary>
    protected virtual void OnCultureChanged() => OnPropertyChanged(string.Empty);

    protected void StopListeningForCultureChanges() =>
        Localizer.Instance.PropertyChanged -= OnLocalizerPropertyChanged;

    private void OnLocalizerPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (string.Equals(e.PropertyName, nameof(Localizer.Culture), StringComparison.Ordinal))
        {
            OnCultureChanged();
        }
    }
}
