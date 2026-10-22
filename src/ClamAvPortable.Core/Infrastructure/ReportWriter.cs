using System.Text;
using ClamAvPortable.Core.Engine;

namespace ClamAvPortable.Core.Infrastructure;

public static class ReportWriter
{
    /// <summary>CSV cell with RFC-4180 quoting plus spreadsheet-formula neutralisation (a file named "=cmd|..." must not execute when opened in Excel).</summary>
    public static string Csv(string? v)
    {
        var s = v ?? "";
        if (s.Length > 0 && "=+-@\t\r".IndexOf(s[0]) >= 0) s = "'" + s;
        return s.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }

    public static string BuildCsv(IEnumerable<Finding> findings)
    {
        var sb = new StringBuilder("Path,Detection,Action,TimestampUtc\r\n");
        foreach (var f in findings) sb.Append(Csv(f.Path)).Append(',').Append(Csv(f.Signature)).Append(',').Append(Csv(f.ActionTaken ?? "none")).Append(',').Append(f.TimestampUtc.ToString("o")).Append("\r\n");
        return sb.ToString();
    }

    public static string BuildText(ScanResult r, string engineVersion, string databaseInfo, IEnumerable<string> targets)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Outcome: {r.Outcome} (engine exit code {r.ExitCode})");
        sb.AppendLine($"Engine: {engineVersion}   Database: {databaseInfo}");
        sb.AppendLine($"Targets: {string.Join("; ", targets)}");
        sb.AppendLine($"Files enumerated: {r.FilesEnumerated}   Results received from engine: {r.FilesProcessed}   Detections: {r.Findings.Count}   Issues: {r.Issues.Count}");
        sb.AppendLine($"Duration: {r.Elapsed:hh\\:mm\\:ss}");
        if (r.PreflightFailure is not null) sb.AppendLine("Not started: " + r.PreflightFailure);
        foreach (var f in r.Findings) sb.AppendLine($"FOUND  {f.Path}  [{f.Signature}]  action={f.ActionTaken ?? "none"}");
        foreach (var i in r.Issues) sb.AppendLine($"ISSUE  {i.Path}  {i.Message}");
        foreach (var m in r.EngineMessages) sb.AppendLine("ENGINE " + m);
        return sb.ToString();
    }
}
