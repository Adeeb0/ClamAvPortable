namespace ClamAvPortable.Core.Infrastructure;

public static class PathSafety
{
    private static StringComparison Cmp => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private static string WithSep(string p) =>
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)) + Path.DirectorySeparatorChar;

    /// <summary>True only if candidate resolves strictly inside root after canonicalisation (blocks ../ traversal).</summary>
    public static bool IsInside(string root, string candidate)
    {
        var r = WithSep(root);
        var c = Path.GetFullPath(candidate);
        return c.StartsWith(r, Cmp) && c.Length > r.Length;
    }

    public static bool IsSameOrInside(string root, string candidate) =>
        string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)),
                      Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate)), Cmp)
        || IsInside(root, candidate);

    /// <summary>The quarantine folder must never overlap a scan target, or quarantined files get rescanned.</summary>
    public static string? ValidateQuarantine(string quarantineDir, IEnumerable<string> targets)
    {
        foreach (var t in targets)
        {
            if (IsSameOrInside(t, quarantineDir)) return $"Quarantine folder is inside scan target '{t}'.";
            if (IsSameOrInside(quarantineDir, t)) return $"Scan target '{t}' is inside the quarantine folder.";
        }
        return null;
    }

    private static readonly char[] Reserved = "\\/:*?\"<>|".ToCharArray();

    /// <summary>Safe single file name for report/quarantine output. Fixed reserved set (not OS-dependent) so output is valid on any Windows volume.</summary>
    public static string SafeFileName(string name)
    {
        var s = new string(name.Select(ch => ch < 32 || Array.IndexOf(Reserved, ch) >= 0 ? '_' : ch).ToArray()).Trim(' ', '.');
        return s.Length == 0 ? "_" : (s.Length > 120 ? s[..120] : s);
    }
}
