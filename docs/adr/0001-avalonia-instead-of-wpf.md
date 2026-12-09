# ADR 0001 — Use Avalonia UI instead of WPF
Status: Accepted
WPF runs only on Windows. Requirement is Windows + macOS + Android + iOS with C#/XAML. Avalonia is XAML-based, MVVM-friendly,
supports Windows, macOS, Linux, Android, iOS from one codebase, and is the closest to WPF skills. Alternative .NET MAUI
(no Linux, weaker desktop story, macOS via Catalyst) rejected for desktop quality; can be revisited. Core stays UI-agnostic so
the UI layer can be swapped. Consequence: macOS/iOS builds require macOS CI or a Mac.
