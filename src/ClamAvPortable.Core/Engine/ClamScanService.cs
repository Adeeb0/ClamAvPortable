using System.Diagnostics;
using System.Text;

namespace ClamAvPortable.Core.Engine;

public sealed record Finding(string Path, string Signature, string? ActionTaken, DateTime TimestampUtc);

public sealed record ScanResult(ScanOutcome Outcome, int ExitCode, IReadOnlyList<Finding> Findings, IReadOnlyList<ScanIssue> Issues,
    IReadOnlyList<string> EngineMessages, ScanSummary Summary, int FilesEnumerated, int FilesProcessed, TimeSpan Elapsed, string? PreflightFailure = null);

public static class ClamScanService
{
    public static async Task<ScanResult> RunAsync(ScanOptions o, EngineLayout layout, IProgress<ProgressSnapshot>? progress,
        Action<Finding>? onFinding, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        ScanResult Fail(string why) => new(ScanOutcome.OperationalError, -1, [], [], [], new(null, null, null, null, null), 0, 0, sw.Elapsed, why);

        // ---- preflight: never start a scan we know cannot work ----
        var missing = layout.MissingFiles();
        if (missing.Count > 0) return Fail("Engine files missing: " + string.Join(", ", missing.Select(Path.GetFileName)));
        if (o.Targets.Count == 0) return Fail("No scan targets selected.");
        if (o.DatabaseOverride is null && !DatabaseInspector.Inspect(layout.DatabaseDir).HasCore)
            return Fail("No usable virus database. Run a database update first.");
        if (o.Action is DetectionAction.Move or DetectionAction.Copy)
        {
            if (string.IsNullOrWhiteSpace(o.ActionDirectory)) return Fail("Quarantine folder not set.");
            if (Infrastructure.PathSafety.ValidateQuarantine(o.ActionDirectory, o.Targets) is { } bad) return Fail(bad);
            Directory.CreateDirectory(o.ActionDirectory);
        }
        Directory.CreateDirectory(layout.TempDir);

        // ---- enumerate (this is what makes the progress denominator real) ----
        progress?.Report(new(ScanPhase.Enumerating, 0, 0, 0, 0, null, sw.Elapsed, null, null));
        var en = FileEnumerator.Enumerate(o.Targets, o.ExcludeFileRegex, o.ExcludeDirRegex, ct);
        if (en.Files.Count == 0)
            return new(ScanOutcome.Clean, 0, [], en.Issues, [], new(null, null, 0, 0, null), 0, 0, sw.Elapsed);

        var listFile = Path.Combine(layout.TempDir, $"scan-{Guid.NewGuid():N}.lst");
        await File.WriteAllLinesAsync(listFile, en.Files.Select(f => f.Path), new UTF8Encoding(false), ct).ConfigureAwait(false);
        var tracker = new ScanProgressTracker(en.Files);
        var findings = new List<Finding>(); var msgs = new List<string>(); var parsed = new List<ScanLine>(); var gate = new object();
        var lastReport = DateTime.MinValue;

        void OnLine(string raw)
        {
            var pl = ScanOutputParser.Parse(raw);
            lock (gate)
            {
                parsed.Add(pl);
                switch (pl.Kind)
                {
                    case LineKind.Ok: tracker.OnResult(pl.Path!); break;
                    case LineKind.Found:
                        tracker.OnResult(pl.Path!);
                        var f = new Finding(pl.Path!, pl.Detail!, null, DateTime.UtcNow);
                        findings.Add(f); onFinding?.Invoke(f); break;
                    case LineKind.FileError: tracker.OnResult(pl.Path!); en.Issues.Add(new(pl.Path!, pl.Detail!)); break;
                    case LineKind.Action when findings.Count > 0:
                        findings[^1] = findings[^1] with { ActionTaken = pl.Detail }; break;
                    case LineKind.Warning or LineKind.Error: msgs.Add(raw); break;
                }
                if ((DateTime.UtcNow - lastReport).TotalMilliseconds >= 100) { lastReport = DateTime.UtcNow; progress?.Report(tracker.Snapshot()); }
            }
        }

        try
        {
            tracker.StartEngine();
            progress?.Report(tracker.Snapshot());
            var launch = layout.Launch(layout.ClamScanExe, ScanArgumentBuilder.Build(o, layout, listFile));
            var r = await ProcessRunner.RunAsync(launch, OnLine, OnLine, ct).ConfigureAwait(false);
            lock (gate)
            {
                tracker.Finalizing();
                var outcome = ExitCodes.InterpretClamScan(r.ExitCode, r.Cancelled, r.TimedOut);
                if (outcome is ScanOutcome.Clean or ScanOutcome.InfectedFound) tracker.Finish();
                var snap = tracker.Snapshot();
                progress?.Report(snap);
                if (outcome is ScanOutcome.Clean or ScanOutcome.InfectedFound && snap.FilesProcessed != en.Files.Count)
                    msgs.Add($"Diagnostic: engine reported {snap.FilesProcessed} results for {en.Files.Count} enumerated files.");
                return new ScanResult(outcome, r.ExitCode, findings.ToList(), en.Issues.ToList(), msgs.ToList(),
                    ScanOutputParser.ParseSummary(parsed), en.Files.Count, snap.FilesProcessed, sw.Elapsed);
            }
        }
        finally { try { File.Delete(listFile); } catch (IOException) { } }
    }
}
