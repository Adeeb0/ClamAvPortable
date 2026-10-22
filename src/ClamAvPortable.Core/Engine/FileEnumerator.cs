using System.Text.RegularExpressions;

namespace ClamAvPortable.Core.Engine;

public sealed record ScanIssue(string Path, string Message);
public sealed record EnumerationResult(List<ScanFileEntry> Files, List<ScanIssue> Issues);

public static class FileEnumerator
{
    /// <summary>
    /// Builds the exact list clamscan will scan. Reparse points (symlinks/junctions) are skipped, not followed.
    /// Inaccessible paths are reported as issues instead of silently shrinking coverage.
    /// </summary>
    public static EnumerationResult Enumerate(IEnumerable<string> targets, IEnumerable<string> excludeFile,
        IEnumerable<string> excludeDir, CancellationToken ct)
    {
        var rf = excludeFile.Select(Compile).ToList();
        var rd = excludeDir.Select(Compile).ToList();
        var res = new EnumerationResult(new(), new());
        var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

        foreach (var t in targets)
        {
            ct.ThrowIfCancellationRequested();
            var full = Path.GetFullPath(t);
            if (File.Exists(full)) AddFile(full, rf, res, seen);
            else if (Directory.Exists(full)) Walk(full, rf, rd, res, seen, ct);
            else res.Issues.Add(new(t, "Target does not exist or is not accessible."));
        }
        return res;
    }

    private static Regex Compile(string pattern) => new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static void AddFile(string path, List<Regex> rf, EnumerationResult res, HashSet<string> seen)
    {
        if (rf.Any(r => r.IsMatch(path)) || !seen.Add(path)) return;
        try { res.Files.Add(new ScanFileEntry(path, new FileInfo(path).Length)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { res.Issues.Add(new(path, ex.Message)); }
    }

    private static void Walk(string dir, List<Regex> rf, List<Regex> rd, EnumerationResult res, HashSet<string> seen, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (rd.Any(r => r.IsMatch(dir))) return;
        try
        {
            foreach (var f in Directory.EnumerateFiles(dir))
            {
                if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0) continue;
                AddFile(f, rf, res, seen);
            }
            foreach (var d in Directory.EnumerateDirectories(dir))
            {
                if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                Walk(d, rf, rd, res, seen, ct);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { res.Issues.Add(new(dir, ex.Message)); }
    }
}
