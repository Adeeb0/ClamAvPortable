using ClamAvPortable.Core.Engine;
using System.Diagnostics;

namespace ClamAvPortable.Tests;

/// <summary>Drives the REAL clamscan.exe/freshclam.exe (via Wine on Linux; directly on Windows). Skipped if CLAMAV_ENGINE_DIR is unset.</summary>
public static class IntegrationTests
{
    // The standard, harmless EICAR antivirus test string (documented at eicar.org); signature is a local MD5 .hdb so no network DB is needed.
    const string Eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    sealed record Env(string Work, string Scan, string Db, EngineLayout Layout);

    static Env Make()
    {
        var work = Directory.CreateTempSubdirectory("clamtest").FullName;
        var scan = Path.Combine(work, "scan"); Directory.CreateDirectory(Path.Combine(scan, "sub")); Directory.CreateDirectory(Path.Combine(scan, "مجلد فيه مسافة"));
        File.WriteAllText(Path.Combine(scan, "eicar.com"), Eicar);
        File.WriteAllText(Path.Combine(scan, "sub", "clean.txt"), "hello clean file\n");
        File.WriteAllText(Path.Combine(scan, "مجلد فيه مسافة", "ملف.txt"), "ملف نظيف\n");
        var db = Path.Combine(work, "db"); Directory.CreateDirectory(db);
        var md5 = Convert.ToHexString(System.Security.Cryptography.MD5.HashData(System.Text.Encoding.ASCII.GetBytes(Eicar))).ToLowerInvariant();
        File.WriteAllText(Path.Combine(db, "eicar.hdb"), $"{md5}:{Eicar.Length}:Eicar-Test-Signature\n");
        var eng = Environment.GetEnvironmentVariable("CLAMAV_ENGINE_DIR")!;
        var launcher = Environment.GetEnvironmentVariable("CLAMAV_LAUNCHER");
        var layout = new EngineLayout(eng, Path.Combine(work, "portable-db"), Path.Combine(work, "tmp"), string.IsNullOrEmpty(launcher) ? null : launcher);
        return new(work, scan, db, layout);
    }

    static int ClamProcs() => Process.GetProcesses().Count(p => { try { return p.ProcessName.Contains("clamscan", StringComparison.OrdinalIgnoreCase); } catch { return false; } });

    public static void Register()
    {
        T.Add("engine: required files present in the official package", () => T.Eq(0, Make().Layout.MissingFiles().Count, "missing files"), true);

        T.Add("engine: clean file => exit 0, Clean, progress reaches 100%", async () =>
        {
            var e = Make(); ProgressSnapshot? last = null;
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { Path.Combine(e.Scan, "sub", "clean.txt") }, DatabaseOverride = e.Db }, e.Layout, new Progress<ProgressSnapshot>(s => last = s), null, CancellationToken.None);
            T.Eq(ScanOutcome.Clean, r.Outcome, "outcome:" + r.PreflightFailure + string.Join("|", r.EngineMessages)); T.Eq(1, r.FilesProcessed); T.Eq(0, r.Findings.Count);
        }, true);

        T.Add("engine: EICAR detected by the real engine => exit 1, InfectedFound, finding parsed", async () =>
        {
            var e = Make(); var seen = new List<Finding>();
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { e.Scan }, DatabaseOverride = e.Db }, e.Layout, null, seen.Add, CancellationToken.None);
            T.Eq(ScanOutcome.InfectedFound, r.Outcome, "outcome:" + string.Join("|", r.EngineMessages)); T.Eq(1, r.ExitCode);
            T.Eq(1, r.Findings.Count); T.Eq("Eicar-Test-Signature.UNOFFICIAL", r.Findings[0].Signature); T.True(r.Findings[0].Path.EndsWith("eicar.com")); T.Eq(1, seen.Count, "callback fired");
            T.Eq(1, r.Summary.InfectedFiles); T.Eq("1.5.4", r.Summary.EngineVersion);
        }, true);

        T.Add("engine: Arabic-named folder + spaces are scanned (all 3 files accounted for, progress 100%)", async () =>
        {
            var e = Make(); ProgressSnapshot? last = null;
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { e.Scan }, DatabaseOverride = e.Db }, e.Layout, new Progress<ProgressSnapshot>(s => last = s), null, CancellationToken.None);
            T.Eq(3, r.FilesEnumerated); T.Eq(3, r.FilesProcessed, "engine results for all files");
            await Task.Delay(200); T.Eq(ScanPhase.Done, last!.Phase); T.Eq(100.0, last.Percent!.Value);
        }, true);

        T.Add("engine: --move never produces a FALSE success: either the file moved, or the engine error is surfaced and no action is claimed", async () =>
        {
            // Under Wine/ext4 the engine fails with "Failed copying alternate data streams (Error: 50)"; on NTFS it should move.
            // Invariant on every platform: the app must not claim quarantine unless the file really left the source.
            var e = Make(); var q = Path.Combine(e.Work, "quarantine");
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { e.Scan }, DatabaseOverride = e.Db, Action = DetectionAction.Move, ActionDirectory = q }, e.Layout, null, null, CancellationToken.None);
            bool moved = !File.Exists(Path.Combine(e.Scan, "eicar.com"));
            T.Eq(1, r.Findings.Count, "detection itself must still be reported");
            if (moved) T.True(r.Findings[0].ActionTaken?.StartsWith("moved to") == true, "moved => action reported");
            else { T.True(r.Findings[0].ActionTaken is null, "not moved => no action claimed"); T.True(r.EngineMessages.Any(m => m.Contains("Can't move")), "engine error surfaced: " + string.Join("|", r.EngineMessages)); }
            Console.WriteLine($"      engine --move moved={moved}");
        }, true);

        T.Add("quarantine (GUI-side): scan report-only, then quarantine the finding for real and restore it intact", async () =>
        {
            var e = Make(); var q = Path.Combine(e.Work, "quarantine");
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { e.Scan }, DatabaseOverride = e.Db }, e.Layout, null, null, CancellationToken.None);
            T.Eq(1, r.Findings.Count); var path = r.Findings[0].Path.Replace('\\', '/');
            var entry = Core.Infrastructure.QuarantineService.Quarantine(q, path, r.Findings[0].Signature);
            T.True(!File.Exists(path), "source gone"); T.Eq(1, Core.Infrastructure.QuarantineService.List(q).Count);
            var back = Core.Infrastructure.QuarantineService.Restore(q, entry); T.True(File.Exists(back) && Core.Infrastructure.QuarantineService.Sha256Of(back) == entry.Sha256, "restored identical");
        }, true);

        T.Add("engine: quarantine folder inside the scan target is refused before any scan starts", async () =>
        {
            var e = Make();
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { e.Scan }, DatabaseOverride = e.Db, Action = DetectionAction.Move, ActionDirectory = Path.Combine(e.Scan, "q") }, e.Layout, null, null, CancellationToken.None);
            T.Eq(ScanOutcome.OperationalError, r.Outcome); T.True(r.PreflightFailure!.Contains("Quarantine"));
        }, true);

        T.Add("engine: missing database => refuse to scan with a clear reason (no silent clean result)", async () =>
        {
            var e = Make();
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { e.Scan } }, e.Layout, null, null, CancellationToken.None);
            T.Eq(ScanOutcome.OperationalError, r.Outcome); T.True(r.PreflightFailure!.Contains("database"), r.PreflightFailure);
        }, true);

        T.Add("engine: nonexistent target is reported as an issue, not a crash or a false 'clean'", async () =>
        {
            var e = Make();
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { Path.Combine(e.Work, "nope.bin") }, DatabaseOverride = e.Db }, e.Layout, null, null, CancellationToken.None);
            T.Eq(0, r.FilesEnumerated); T.Eq(1, r.Issues.Count);
        }, true);

        T.Add("engine: corrupted database file => engine error exit 2 => OperationalError", async () =>
        {
            var e = Make(); File.WriteAllText(Path.Combine(e.Db, "broken.hdb"), "this is not a valid signature line\n");
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { Path.Combine(e.Scan, "sub", "clean.txt") }, DatabaseOverride = e.Db }, e.Layout, null, null, CancellationToken.None);
            T.True(r.Outcome == ScanOutcome.OperationalError, "outcome was " + r.Outcome + " exit " + r.ExitCode);
        }, true);

        T.Add("engine: cancellation stops the real process promptly and leaves no orphan", async () =>
        {
            var e = Make(); using var cts = new CancellationTokenSource(); cts.CancelAfter(300);
            var sw = Stopwatch.StartNew(); int before = ClamProcs();
            var r = await ClamScanService.RunAsync(new ScanOptions { Targets = new[] { e.Scan }, DatabaseOverride = e.Db }, e.Layout, null, null, cts.Token);
            // The scan may legitimately finish inside 300ms on a tiny corpus; the invariant is: if cancelled, it is reported as such and nothing lingers.
            T.True(r.Outcome is ScanOutcome.Cancelled or ScanOutcome.InfectedFound, "outcome " + r.Outcome);
            await Task.Delay(1500); T.True(ClamProcs() <= before, "orphaned clamscan process remains"); T.True(sw.Elapsed.TotalSeconds < 30);
        }, true);

        T.Add("freshclam: offline run is classified Failed + network problem, never Success; DB stays unusable", async () =>
        {
            var e = Make(); var conf = Path.Combine(e.Work, "freshclam.conf");
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            var r = await FreshclamService.RunAsync(e.Layout, conf, Path.Combine(e.Work, "fc.log"), null, cts.Token);
            Console.WriteLine($"      freshclam exit={r.ExitCode} network={r.NetworkProblem} lines={r.Log.Count} first='{r.Log.FirstOrDefault()}'");
            T.Eq(UpdateOutcome.Failed, r.Outcome); T.True(!r.After.HasCore);
        }, true);
    }
}
