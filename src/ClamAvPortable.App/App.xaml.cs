using System.Windows;
using ClamAvPortable.App.Infrastructure;
using ClamAvPortable.App.ViewModels;
using ClamAvPortable.App.Views;
using ClamAvPortable.Core.Infrastructure;

namespace ClamAvPortable.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Centralised handler: show an understandable message instead of a crash dialog; details go to the portable log.
        DispatcherUnhandledException += (_, ex) =>
        {
            try { File.AppendAllText(Path.Combine(Services.Paths.LogsDir, "app-errors.log"), $"{DateTime.UtcNow:o} {ex.Exception}\n"); } catch (IOException) { }
            MessageBox.Show(ex.Exception.Message, Loc.Get("AppTitle"), MessageBoxButton.OK, MessageBoxImage.Error);
            ex.Handled = true;
        };
        Services.Init();
        Loc.Apply(Services.Settings.Language);
        new MainWindow { DataContext = new MainViewModel() }.Show();
    }
}

/// <summary>Tiny composition root (no DI container: the app has one window pair and a handful of services).</summary>
public static class Services
{
    public static PortablePaths Paths { get; private set; } = null!;
    public static AppSettings Settings { get; set; } = new();
    public static OperationGate Gate { get; } = new();
    public static IReadOnlyList<string> StartupProblems { get; private set; } = Array.Empty<string>();

    public static void Init()
    {
        Paths = PortablePaths.FromBaseDirectory();
        StartupProblems = Paths.EnsureWritable();          // read-only USB / locked folder is reported, not ignored
        Settings = SettingsStore.Load(Paths.SettingsFile);
    }

    public static Core.Engine.EngineLayout Layout() => new(Paths.EngineDir, Paths.DatabaseDir, Paths.TempDir);
    public static void SaveSettings() => SettingsStore.Save(Paths.SettingsFile, Settings);
}
