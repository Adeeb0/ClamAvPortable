namespace ClamAvPortable.Core.Infrastructure;

/// <summary>All writable state lives under the application folder. Nothing is written to AppData/registry.</summary>
public sealed class PortablePaths
{
    public string Root { get; }
    public string EngineDir => Path.Combine(Root, "engine");
    public string DataDir => Path.Combine(Root, "data");
    public string DatabaseDir => Path.Combine(DataDir, "database");
    public string QuarantineDir => Path.Combine(DataDir, "quarantine");
    public string LogsDir => Path.Combine(DataDir, "logs");
    public string ReportsDir => Path.Combine(DataDir, "reports");
    public string TempDir => Path.Combine(DataDir, "tmp");
    public string UpdatesDir => Path.Combine(DataDir, "updates");
    public string ConfigDir => Path.Combine(Root, "config");
    public string SettingsFile => Path.Combine(ConfigDir, "Portable-Settings.json");

    public PortablePaths(string root) => Root = Path.GetFullPath(root);

    /// <summary>Resolves relative to the executable, never the current working directory.</summary>
    public static PortablePaths FromBaseDirectory() => new(AppContext.BaseDirectory);

    public IEnumerable<string> WritableDirectories() =>
        new[] { DataDir, DatabaseDir, QuarantineDir, LogsDir, ReportsDir, TempDir, UpdatesDir, ConfigDir };

    /// <summary>Creates writable dirs and proves each is writable (read-only media / USB lock detection).</summary>
    public IReadOnlyList<string> EnsureWritable()
    {
        var problems = new List<string>();
        foreach (var d in WritableDirectories())
        {
            try
            {
                Directory.CreateDirectory(d);
                var probe = Path.Combine(d, $".w{Environment.ProcessId}");
                File.WriteAllText(probe, "x");
                File.Delete(probe);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                problems.Add($"{d}: {ex.Message}");
            }
        }
        return problems;
    }
}
