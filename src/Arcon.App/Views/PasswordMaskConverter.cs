using System.Globalization;
using Avalonia.Data.Converters;

namespace Arcon.App.Views;

/// <summary>Turns "is the password visible" into the mask character used by a <see cref="Avalonia.Controls.TextBox"/>.</summary>
public sealed class PasswordMaskConverter : IValueConverter
{
    public static PasswordMaskConverter Instance { get; } = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? '\0' : '●';

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
