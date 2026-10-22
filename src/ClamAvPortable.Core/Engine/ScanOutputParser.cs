using System.Text.RegularExpressions;

namespace ClamAvPortable.Core.Engine;

public enum LineKind { Ok, Found, FileError, Action, Warning, Error, SummaryStat, Other }

public sealed record ScanLine(LineKind Kind, string Raw, string? Path = null, string? Detail = null);

public sealed record ScanSummary(int? KnownViruses, string? EngineVersion, int? ScannedFiles, int? InfectedFiles, int? ScannedDirectories);

/// <summary>
/// Formats observed from the real clamscan.exe 1.5.4 (see tests/*Integration*). Note custom signatures print
/// "Name.UNOFFICIAL FOUND". Per-file lines are matched from the right so Windows "C:\" paths cannot confuse the split.
/// </summary>
public static class ScanOutputParser
{
    private static readonly Regex Ok = new(@"^(?<p>.+): OK$", RegexOptions.Compiled);
    private static readonly Regex Found = new(@"^(?<p>.+): (?<s>\S+) FOUND$", RegexOptions.Compiled);
    private static readonly Regex FileErr = new(@"^(?<p>.+): (?<m>.+) ERROR$", RegexOptions.Compiled);
    private static readonly Regex Act = new(@"^(?<p>.+): (?<m>(moved to|copied to) '.*'|Removed\.)$", RegexOptions.Compiled);
    private static readonly Regex Stat = new(@"^(?<k>Known viruses|Engine version|Scanned directories|Scanned files|Infected files): (?<v>.+)$", RegexOptions.Compiled);

    public static ScanLine Parse(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return new(LineKind.Other, line);
        if (line.StartsWith("WARNING:", StringComparison.Ordinal) || line.StartsWith("LibClamAV Warning:", StringComparison.Ordinal))
            return new(LineKind.Warning, line, Detail: line);
        if (line.StartsWith("ERROR:", StringComparison.Ordinal) || line.StartsWith("LibClamAV Error:", StringComparison.Ordinal))
            return new(LineKind.Error, line, Detail: line);
        if (Stat.Match(line) is { Success: true } sm) return new(LineKind.SummaryStat, line, sm.Groups["k"].Value, sm.Groups["v"].Value);
        if (Act.Match(line) is { Success: true } am) return new(LineKind.Action, line, am.Groups["p"].Value, am.Groups["m"].Value);
        if (Found.Match(line) is { Success: true } fm) return new(LineKind.Found, line, fm.Groups["p"].Value, fm.Groups["s"].Value);
        if (Ok.Match(line) is { Success: true } om) return new(LineKind.Ok, line, om.Groups["p"].Value);
        if (FileErr.Match(line) is { Success: true } em) return new(LineKind.FileError, line, em.Groups["p"].Value, em.Groups["m"].Value);
        return new(LineKind.Other, line);
    }

    public static ScanSummary ParseSummary(IEnumerable<ScanLine> lines)
    {
        int? kv = null, sf = null, inf = null, sd = null; string? ev = null;
        foreach (var l in lines.Where(l => l.Kind == LineKind.SummaryStat))
        {
            _ = int.TryParse(l.Detail, out var n);
            switch (l.Path)
            {
                case "Known viruses": kv = n; break;
                case "Engine version": ev = l.Detail; break;
                case "Scanned files": sf = n; break;
                case "Infected files": inf = n; break;
                case "Scanned directories": sd = n; break;
            }
        }
        return new(kv, ev, sf, inf, sd);
    }

    /// <summary>Normalises separators/case so "t/scan/a.txt" and "t\scan\a.txt" compare equal.</summary>
    public static string NormalizePath(string p) => p.Replace('/', '\\').TrimEnd('\\').ToUpperInvariant();
}
