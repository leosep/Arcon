using Avalonia.Data;
using Avalonia.Markup.Xaml;

namespace Arcon.App.Localization;

/// <summary>
/// <c>Text="{loc:Tr Setup_Title}"</c>: binds a control property to the localized string for a key.
/// <para>
/// The extension returns an ordinary <see cref="Binding"/> whose <c>Source</c> is <see cref="Localizer.Instance"/>
/// (never the view's data context), so it works with <c>AvaloniaUseCompiledBindingsByDefault</c> and does not
/// interfere with <c>x:DataType</c>. The path is the localizer indexer, which raises <c>Item[]</c> on a language
/// change, so every bound control re-reads its text immediately.
/// </para>
/// </summary>
public sealed class TrExtension : MarkupExtension
{
    public TrExtension()
    {
    }

    public TrExtension(string key) => Key = key;

    [ConstructorArgument("key")]
    public string Key { get; set; } = string.Empty;

    public override object ProvideValue(IServiceProvider serviceProvider) => CreateBinding(Key);

    /// <summary>Builds the same binding from code (used by tests and by controls created in C#).</summary>
    public static IBinding CreateBinding(string key) => new Binding("[" + key + "]")
    {
        Source = Localizer.Instance,
        Mode = BindingMode.OneWay,
    };
}
