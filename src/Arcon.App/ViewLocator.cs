using Avalonia.Controls;
using Avalonia.Controls.Templates;

namespace Arcon.App;

/// <summary>
/// Maps view models to views by convention (FooViewModel -> Views.FooView). Keeps the shell free of
/// switch statements and lets screens navigate by constructing a view model only.
/// </summary>
public sealed class ViewLocator : IDataTemplate
{
    public Control Build(object? data)
    {
        if (data is null) return new TextBlock { Text = "No screen." };

        var name = data.GetType().FullName!
            .Replace("ViewModels", "Views", StringComparison.Ordinal)
            .Replace("ViewModel", "View", StringComparison.Ordinal);

        var type = Type.GetType(name);
        if (type is null)
        {
            return new TextBlock { Text = "Missing view: " + name };
        }

        return (Control)Activator.CreateInstance(type)!;
    }

    public bool Match(object? data) => data is not null && data.GetType().Name.EndsWith("ViewModel", StringComparison.Ordinal);
}
