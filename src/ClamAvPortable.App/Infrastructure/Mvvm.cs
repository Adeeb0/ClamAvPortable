using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Input;

namespace ClamAvPortable.App.Infrastructure;

public abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name)); return true;
    }
    protected void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public sealed class RelayCommand : ICommand
{
    private readonly Func<object?, Task>? _async; private readonly Action<object?>? _sync; private readonly Func<object?, bool>? _can; private bool _running;
    public RelayCommand(Action<object?> run, Func<object?, bool>? can = null) { _sync = run; _can = can; }
    public RelayCommand(Func<object?, Task> run, Func<object?, bool>? can = null) { _async = run; _can = can; }
    public event EventHandler? CanExecuteChanged { add => CommandManager.RequerySuggested += value; remove => CommandManager.RequerySuggested -= value; }
    public bool CanExecute(object? p) => !_running && (_can?.Invoke(p) ?? true);
    public async void Execute(object? p)
    {
        if (!CanExecute(p)) return;
        try { _running = true; CommandManager.InvalidateRequerySuggested(); if (_async is not null) await _async(p); else _sync!(p); }
        finally { _running = false; CommandManager.InvalidateRequerySuggested(); }
    }
}

/// <summary>Language switching: swaps the Strings dictionary at runtime; AppFlowDirection (in the dictionary) drives RTL/LTR for every window.</summary>
public static class Loc
{
    public static string Get(string key) => Application.Current.TryFindResource(key) as string ?? key;
    public static string Format(string key, params object[] a) => string.Format(Get(key), a);

    public static void Apply(string lang)
    {
        var md = Application.Current.Resources.MergedDictionaries;
        var old = md.FirstOrDefault(d => d.Source?.OriginalString.Contains("Strings.") == true);
        var neu = new ResourceDictionary { Source = new Uri($"Resources/Strings.{(lang == "ar" ? "ar" : "en")}.xaml", UriKind.Relative) };
        if (old is not null) md.Remove(old);
        md.Add(neu);
    }
}
