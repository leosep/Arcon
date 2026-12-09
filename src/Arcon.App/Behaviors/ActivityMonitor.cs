using System.Windows.Input;
using Avalonia;
using Avalonia.Input;
using Avalonia.Interactivity;

namespace Arcon.App.Behaviors;

/// <summary>
/// Wires "the user is still here" input events to a command so the auto-lock timer can be reset
/// without any logic in the window code-behind. Purely UI plumbing: no vault data is touched.
/// </summary>
public static class ActivityMonitor
{
    public static readonly AttachedProperty<ICommand?> CommandProperty =
        AvaloniaProperty.RegisterAttached<InputElement, ICommand?>("Command", typeof(ActivityMonitor));

    static ActivityMonitor()
    {
        CommandProperty.Changed.AddClassHandler<InputElement>(OnCommandChanged);
    }

    public static void SetCommand(InputElement element, ICommand? value) => element.SetValue(CommandProperty, value);

    public static ICommand? GetCommand(InputElement element) => element.GetValue(CommandProperty);

    private static void OnCommandChanged(InputElement element, AvaloniaPropertyChangedEventArgs args)
    {
        if (args.OldValue is not null) return;

        element.AddHandler(InputElement.PointerMovedEvent, OnInput, RoutingStrategies.Tunnel);
        element.AddHandler(InputElement.PointerPressedEvent, OnInput, RoutingStrategies.Tunnel);
        element.AddHandler(InputElement.KeyDownEvent, OnInput, RoutingStrategies.Tunnel);
        element.AddHandler(InputElement.TextInputEvent, OnInput, RoutingStrategies.Tunnel);
        element.AddHandler(InputElement.PointerWheelChangedEvent, OnInput, RoutingStrategies.Tunnel);
    }

    private static void OnInput(object? sender, RoutedEventArgs e)
    {
        if (sender is not InputElement element) return;
        var command = GetCommand(element);
        if (command is null) return;
        if (command.CanExecute(null)) command.Execute(null);
    }
}
