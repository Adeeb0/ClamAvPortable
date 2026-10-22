using System.Text.Json;
using System.Text.Json.Serialization;

namespace ClamAvPortable.Core.Infrastructure;

public sealed class AppSettings
{
    public string Language { get; set; } = "en";            // "en" | "ar"
    public string DefaultProfile { get; set; } = "Quick";
    public List<string> DefaultTargets { get; set; } = new();
    public List<string> ExcludeFileRegex { get; set; } = new();
    public List<string> ExcludeDirRegex { get; set; } = new();
    public string DetectionAction { get; set; } = "ReportOnly"; // ReportOnly | Move (Remove is never a persisted default)
    public bool DetectPua { get; set; }
    public bool AlertEncrypted { get; set; }
    public bool AlertMacros { get; set; }
    public bool ConfirmBeforeQuarantine { get; set; } = true;
    public int LogRetentionDays { get; set; } = 30;
    public string? GuiReleaseFeedUrl { get; set; }           // null => GUI self-update disabled (no invented feed)
    [JsonIgnore] public static string[] SupportedLanguages => new[] { "en", "ar" };
}

public static class SettingsStore
{
    private static readonly JsonSerializerOptions Opt = new() { WriteIndented = true };

    /// <summary>Corrupt/missing file => defaults (never crash on startup); the bad file is kept as .bad.</summary>
    public static AppSettings Load(string path)
    {
        try
        {
            if (!File.Exists(path)) return new AppSettings();
            var s = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Opt) ?? new AppSettings();
            if (!AppSettings.SupportedLanguages.Contains(s.Language)) s.Language = "en";
            return s;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            try { File.Move(path, path + ".bad", true); } catch (IOException) { }
            return new AppSettings();
        }
    }

    /// <summary>Atomic: write temp then replace, so a power loss never leaves a half-written file.</summary>
    public static void Save(string path, AppSettings s)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(s, Opt));
        File.Move(tmp, path, true);
    }
}
