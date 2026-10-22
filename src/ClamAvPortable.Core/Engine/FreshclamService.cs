using System.Text.RegularExpressions;

namespace ClamAvPortable.Core.Engine;

public enum UpdateOutcome { Success, Failed, Cancelled }
public sealed record UpdateResult(UpdateOutcome Outcome, int ExitCode, IReadOnlyList<string> Log, bool NetworkProblem, DatabaseInfo After);

public static class FreshclamService
{
    private static readonly Regex Pct = new(@"(?<n>\d{1,3})%", RegexOptions.Compiled);

    /// <summary>Minimal portable config; all paths go via flags so no path-quoting rules of the .conf parser are relied on.</summary>
    public static void WriteConfig(string path) =>
        File.WriteAllText(path, "DatabaseMirror database.clamav.net\nMaxAttempts 3\nConnectTimeout 30\nReceiveTimeout 60\n");

    public static List<string> BuildArgs(string configFile, EngineLayout l, string logFile) => new()
    {
        "--stdout", "--show-progress", "--no-warnings",
        "--config-file=" + configFile, "--datadir=" + l.DatabaseDir, "--cvdcertsdir=" + l.CertsDir, "--log=" + logFile,
    };

    public static int? TryPercent(string line) => Pct.Match(line) is { Success: true } m && int.TryParse(m.Groups["n"].Value, out var n) && n <= 100 ? n : null;

    public static bool LooksLikeNetworkProblem(IEnumerable<string> log) =>
        log.Any(x => Regex.IsMatch(x, @"(?i)(could not resolve|couldn't resolve|name or service not known|connection (timed out|refused)|network|can't connect|failed to connect|dns)"));

    /// <summary>Success requires exit 0, no ERROR lines AND a usable on-disk database afterwards (exit code alone is not trusted).</summary>
    public static async Task<UpdateResult> RunAsync(EngineLayout l, string configFile, string logFile,
        IProgress<(int? percent, string line)>? progress, CancellationToken ct)
    {
        Directory.CreateDirectory(l.DatabaseDir);
        if (!File.Exists(configFile)) WriteConfig(configFile);
        var log = new List<string>(); var gate = new object();
        void Line(string s) { lock (gate) log.Add(s); progress?.Report((TryPercent(s), s)); }
        var r = await ProcessRunner.RunAsync(l.Launch(l.FreshclamExe, BuildArgs(configFile, l, logFile)), Line, Line, ct, TimeSpan.FromMinutes(30)).ConfigureAwait(false);
        var after = DatabaseInspector.Inspect(l.DatabaseDir);
        List<string> snap; lock (gate) snap = log.ToList();
        bool hadError = snap.Any(x => x.StartsWith("ERROR", StringComparison.OrdinalIgnoreCase));
        var outcome = r.Cancelled ? UpdateOutcome.Cancelled
            : (r.ExitCode == 0 && !hadError && after.HasCore && after.Corrupt.Count == 0) ? UpdateOutcome.Success : UpdateOutcome.Failed;
        return new(outcome, r.ExitCode, snap, LooksLikeNetworkProblem(snap), after);
    }
}
