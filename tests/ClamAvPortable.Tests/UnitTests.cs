using ClamAvPortable.Core.Engine;
using ClamAvPortable.Core.Infrastructure;
using ClamAvPortable.Core.Updates;
using System.Text;

namespace ClamAvPortable.Tests;

public static class UnitTests
{
    static EngineLayout L(string d = "/e") => new(d, "/db", "/tmp");

    public static void Register()
    {
        // ---------- parser (formats captured from real clamscan 1.5.4) ----------
        T.Add("parser: OK line", () => { var l = ScanOutputParser.Parse(@"t/scan\sub\clean.txt: OK"); T.Eq(LineKind.Ok, l.Kind); T.Eq(@"t/scan\sub\clean.txt", l.Path); });
        T.Add("parser: FOUND with .UNOFFICIAL suffix", () => { var l = ScanOutputParser.Parse(@"t/scan\eicar.com: Eicar-Test-Signature.UNOFFICIAL FOUND"); T.Eq(LineKind.Found, l.Kind); T.Eq("Eicar-Test-Signature.UNOFFICIAL", l.Detail); });
        T.Add("parser: Windows drive path with colon and spaces", () => { var l = ScanOutputParser.Parse(@"C:\Users\Ali Test\a b.exe: Win.Test.EICAR_HDB-1 FOUND"); T.Eq(@"C:\Users\Ali Test\a b.exe", l.Path); T.Eq("Win.Test.EICAR_HDB-1", l.Detail); });
        T.Add("parser: Arabic path", () => { var l = ScanOutputParser.Parse(@"D:\مجلد فيه مسافة\ملف.txt: OK"); T.Eq(LineKind.Ok, l.Kind); });
        T.Add("parser: file error / moved / warnings / summary", () =>
        {
            T.Eq(LineKind.FileError, ScanOutputParser.Parse(@"C:\x\y.zip: Can't open file ERROR").Kind);
            var a = ScanOutputParser.Parse(@"C:\x\e.com: moved to 'C:\q\e.com'"); T.Eq(LineKind.Action, a.Kind); T.Eq(@"moved to 'C:\q\e.com'", a.Detail);
            T.Eq(LineKind.Action, ScanOutputParser.Parse(@"C:\x\e.com: Removed.").Kind);
            T.Eq(LineKind.Warning, ScanOutputParser.Parse("WARNING: foo: Can't access file").Kind);
            T.Eq(LineKind.Error, ScanOutputParser.Parse("LibClamAV Error: cli_loaddbdir: No supported database files found in x").Kind);
            var s = ScanOutputParser.ParseSummary(new[] { "Known viruses: 8700000", "Engine version: 1.5.4", "Scanned files: 2", "Infected files: 1", "Scanned directories: 2" }.Select(ScanOutputParser.Parse));
            T.Eq(1, s.InfectedFiles); T.Eq(2, s.ScannedFiles); T.Eq("1.5.4", s.EngineVersion);
        });
        T.Add("exit codes: 0 clean, 1 infected, 2 error, other=error, cancel wins", () =>
        {
            T.Eq(ScanOutcome.Clean, ExitCodes.InterpretClamScan(0)); T.Eq(ScanOutcome.InfectedFound, ExitCodes.InterpretClamScan(1));
            T.Eq(ScanOutcome.OperationalError, ExitCodes.InterpretClamScan(2)); T.Eq(ScanOutcome.OperationalError, ExitCodes.InterpretClamScan(137));
            T.Eq(ScanOutcome.Cancelled, ExitCodes.InterpretClamScan(-1, cancelled: true));
        });

        // ---------- argument builder ----------
        T.Add("args: flags present, paths never become flags, spaces stay one argument", () =>
        {
            var a = ScanArgumentBuilder.Build(new ScanOptions { Targets = new[] { "/x" } }, L("/my engine"), "/tmp/a b/list.lst");
            T.True(a.Contains("--file-list=/tmp/a b/list.lst")); T.True(a.Contains("--cvdcertsdir=" + Path.Combine("/my engine", "certs")));
            T.True(a.Contains("--follow-dir-symlinks=0")); T.True(!a.Any(x => x.StartsWith("--remove")));
        });
        T.Add("args: Remove refused without confirmation; Move needs a directory", () =>
        {
            T.Throws<ArgumentException>(() => ScanArgumentBuilder.Build(new ScanOptions { Action = DetectionAction.Remove }, L(), "l"));
            T.Throws<ArgumentException>(() => ScanArgumentBuilder.Build(new ScanOptions { Action = DetectionAction.Move }, L(), "l"));
            T.True(ScanArgumentBuilder.Build(new ScanOptions { Action = DetectionAction.Remove, ConfirmedRemove = true }, L(), "l").Contains("--remove=yes"));
            T.Throws<ArgumentOutOfRangeException>(() => ScanArgumentBuilder.Build(new ScanOptions { MaxFileSizeBytes = 0 }, L(), "l"));
        });

        // ---------- truthful progress ----------
        T.Add("progress: byte-weighted percent, no value before first result", () =>
        {
            var t0 = new DateTime(2026, 1, 1); var clk = t0;
            var tr = new ScanProgressTracker(new[] { new ScanFileEntry("a", 100), new ScanFileEntry("b", 300) }, () => clk);
            T.True(tr.Snapshot().Percent is null, "idle has no percent");
            tr.StartEngine(); T.Eq(ScanPhase.Initializing, tr.Snapshot().Phase); T.True(tr.Snapshot().Percent is null, "DB loading must not show percent");
            tr.OnResult("a"); var s = tr.Snapshot(); T.Eq(ScanPhase.Scanning, s.Phase); T.Eq(25.0, s.Percent!.Value); T.Eq("b", s.CurrentFile);
            tr.OnResult("b"); tr.Finish(); T.Eq(100.0, tr.Snapshot().Percent!.Value);
        });
        T.Add("progress: ETA withheld until sample is defensible, then computed", () =>
        {
            var clk = new DateTime(2026, 1, 1); var files = Enumerable.Range(0, 100).Select(i => new ScanFileEntry("f" + i, 10)).ToList();
            var tr = new ScanProgressTracker(files, () => clk); tr.StartEngine();
            clk = clk.AddSeconds(20); tr.OnResult("f0");                    // DB load took 20s: must NOT inflate the ETA
            clk = clk.AddSeconds(1); for (int i = 1; i < 5; i++) tr.OnResult("f" + i);
            T.True(tr.Snapshot().Eta is null, "too few files/time => no ETA");
            clk = clk.AddSeconds(9); for (int i = 5; i < 20; i++) tr.OnResult("f" + i);  // 20 files in 10s of scanning
            var eta = tr.Snapshot().Eta; T.True(eta is not null, "ETA available");
            T.True(Math.Abs(eta!.Value.TotalSeconds - 40) < 0.5, $"expected ~40s but {eta.Value.TotalSeconds}");
        });
        T.Add("progress: resync after an engine-skipped file; tolerate mangled non-ASCII names", () =>
        {
            var tr = new ScanProgressTracker(new[] { new ScanFileEntry("/a/1", 1), new ScanFileEntry("/a/2", 1), new ScanFileEntry("/a/3", 1), new ScanFileEntry("/a/م", 1) });
            tr.StartEngine(); tr.OnResult("/a/1"); tr.OnResult("/a/3");     // 2 never printed
            T.Eq(0, tr.Mismatches);                                         // resync is not a mismatch
            tr.OnResult("/a/?");                                            // console code page turned Arabic into '?'
            T.Eq(0, tr.Mismatches); T.Eq(75.0, tr.Snapshot().Percent!.Value, "3 of 4 files accounted for; skipped file is not counted as done");
        });

        // ---------- paths / settings ----------
        T.Add("paths: traversal blocked, quarantine overlap detected, safe file names", () =>
        {
            T.True(PathSafety.IsInside("/data/q", "/data/q/a.bin")); T.True(!PathSafety.IsInside("/data/q", "/data/q/../etc/passwd"));
            T.True(!PathSafety.IsInside("/data/q", "/data/qq/a")); T.True(!PathSafety.IsInside("/data/q", "/data/q"));
            T.True(PathSafety.ValidateQuarantine("/data/q", new[] { "/data" }) is not null); T.True(PathSafety.ValidateQuarantine("/data/q", new[] { "/home/u" }) is null);
            var sf = PathSafety.SafeFileName("..\\..\\x:y*.txt"); T.True(sf.IndexOfAny(new[] { '\\', '/', ':', '*' }) < 0, sf);
        });
        T.Add("settings: roundtrip, corrupt file => defaults + .bad kept, bad language => en", () =>
        {
            var d = Directory.CreateTempSubdirectory().FullName; var f = Path.Combine(d, "s.json");
            SettingsStore.Save(f, new AppSettings { Language = "ar", DetectPua = true }); var s = SettingsStore.Load(f); T.Eq("ar", s.Language); T.True(s.DetectPua);
            File.WriteAllText(f, "{ not json"); T.Eq("en", SettingsStore.Load(f).Language); T.True(File.Exists(f + ".bad"));
            File.WriteAllText(f, "{\"Language\":\"xx\"}"); T.Eq("en", SettingsStore.Load(f).Language);
            T.True(new AppSettings().GuiReleaseFeedUrl is null, "GUI feed must default to disabled"); T.Eq("ReportOnly", new AppSettings().DetectionAction);
        });
        T.Add("portable: writable check passes in temp, fails on a file-as-directory", () =>
        {
            var d = Directory.CreateTempSubdirectory().FullName; T.Eq(0, new PortablePaths(d).EnsureWritable().Count);
            var d2 = Directory.CreateTempSubdirectory().FullName; File.WriteAllText(Path.Combine(d2, "data"), "i am a file");
            T.True(new PortablePaths(d2).EnsureWritable().Count > 0, "should report the unwritable path");
        });

        T.Add("quarantine: GUID name, hash recorded, restore verifies hash and never overwrites, tamper refused", () =>
        {
            var d = Directory.CreateTempSubdirectory().FullName; var q = Path.Combine(d, "q"); var f = Path.Combine(d, "bad.exe"); File.WriteAllText(f, "payload");
            var e = Core.Infrastructure.QuarantineService.Quarantine(q, f, "Test.Sig");
            T.True(!File.Exists(f)); T.True(File.Exists(Path.Combine(q, e.Id + ".quarantine"))); T.True(!Directory.EnumerateFiles(q).Any(x => x.EndsWith("bad.exe")), "original name not reused");
            T.Throws<InvalidOperationException>(() => Core.Infrastructure.QuarantineService.Quarantine(q, Path.Combine(q, e.Id + ".quarantine"), "x"));
            File.WriteAllText(f, "someone put a new file here"); T.Throws<IOException>(() => Core.Infrastructure.QuarantineService.Restore(q, e));
            File.Delete(f); T.Eq(f, Core.Infrastructure.QuarantineService.Restore(q, e)); T.Eq("payload", File.ReadAllText(f));
            var e2 = Core.Infrastructure.QuarantineService.Quarantine(q, f, "Test.Sig"); File.AppendAllText(Path.Combine(q, e2.Id + ".quarantine"), "x");
            T.Throws<InvalidDataException>(() => Core.Infrastructure.QuarantineService.Restore(q, e2));
            Core.Infrastructure.QuarantineService.DeletePermanently(q, e2); T.Eq(0, Core.Infrastructure.QuarantineService.List(q).Count);
        });

        T.Add("report: CSV quoting and spreadsheet-formula neutralisation", () =>
        {
            T.Eq("\"a,b\"", ReportWriter.Csv("a,b")); T.Eq("'=cmd|' /c calc'!A1", ReportWriter.Csv("=cmd|' /c calc'!A1")); T.Eq("\"say \"\"hi\"\"\"", ReportWriter.Csv("say \"hi\""));
            var csv = ReportWriter.BuildCsv(new[] { new Finding(@"C:\x\=evil.exe", "Sig.A", null, DateTime.UtcNow) }); T.True(csv.Contains("evil.exe") && csv.Split("\r\n")[1].StartsWith("C:"), csv);
            T.True(ReportWriter.BuildCsv(new[] { new Finding("=HYPERLINK(1)", "S", "moved", DateTime.UtcNow) }).Contains("'=HYPERLINK"));
        });
        T.Add("gate: scan/update are mutually exclusive and release on dispose", () =>
        {
            var g = new OperationGate(); var a = g.TryEnter("scan"); T.True(a is not null); T.True(g.TryEnter("update") is null); T.Eq("scan", g.Current);
            a!.Dispose(); a.Dispose(); T.True(g.Current is null); T.True(g.TryEnter("update") is not null);
        });
        T.Add("engine update check: parses official redirect; rejects off-repo redirect (stubbed HTTP)", async () =>
        {
            var ok = await EngineUpdateChecker.CheckAsync("1.5.3", new StubHandler("https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.4"), CancellationToken.None);
            T.True(ok.UpdateAvailable && ok.Latest!.ToString() == "1.5.4", ok.Error ?? "no error");
            var same = await EngineUpdateChecker.CheckAsync("1.5.4", new StubHandler("https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.4"), CancellationToken.None); T.True(!same.UpdateAvailable);
            var evil = await EngineUpdateChecker.CheckAsync("1.5.3", new StubHandler("https://evil.example/Cisco-Talos/clamav/releases/tag/clamav-9.9.9"), CancellationToken.None);
            T.True(!evil.UpdateAvailable && evil.Latest is null && evil.Error is not null);
        });
        T.Add("localization: EN and AR resource dictionaries define exactly the same keys (no missing/extra strings)", () =>
        {
            var dir = FindResources(); var keys = (string f) => System.Xml.Linq.XDocument.Load(Path.Combine(dir, f)).Descendants()
                .Select(e => (string?)e.Attribute(System.Xml.Linq.XName.Get("Key", "http://schemas.microsoft.com/winfx/2006/xaml"))).Where(k => k is not null).Select(k => k!).ToHashSet();
            var en = keys("Strings.en.xaml"); var ar = keys("Strings.ar.xaml"); T.True(en.Count > 30, "en has " + en.Count);
            T.True(en.SetEquals(ar), "diff: " + string.Join(",", en.Except(ar).Concat(ar.Except(en))));
            T.True(System.IO.File.ReadAllText(Path.Combine(dir, "Strings.ar.xaml")).Contains("RightToLeft")); T.True(System.IO.File.ReadAllText(Path.Combine(dir, "Strings.en.xaml")).Contains("LeftToRight"));
        });

        // ---------- updates ----------
        T.Add("versions: parse tags, order, rc < final, reject junk", () =>
        {
            T.True(ReleaseVersion.TryParse("clamav-1.5.4", out var a)); T.True(ReleaseVersion.TryParse("1.5.3", out var b)); T.True(a.CompareTo(b) > 0);
            T.True(ReleaseVersion.TryParse("1.6.0-rc1", out var rc)); T.True(ReleaseVersion.TryParse("1.6.0", out var fin)); T.True(rc.CompareTo(fin) < 0);
            T.True(ReleaseVersion.TryParse("1.4.6", out var lts)); T.True(lts.CompareTo(a) < 0, "1.4.6 < 1.5.4 numerically");
            T.True(!ReleaseVersion.TryParse("latest", out _)); T.True(!ReleaseVersion.TryParse("1.5.4; rm -rf /", out _));
        });
        T.Add("sources: only official https GitHub release URLs are trusted; asset name is exact", () =>
        {
            ReleaseVersion.TryParse("1.5.4", out var v);
            T.Eq("clamav-1.5.4.win.x64.zip", OfficialSources.EngineZipName(v)); T.True(OfficialSources.IsTrustedEngineAssetUrl(OfficialSources.EngineZipUrl(v)));
            T.True(!OfficialSources.IsTrustedEngineAssetUrl(new Uri("http://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.4/x.zip")));
            T.True(!OfficialSources.IsTrustedEngineAssetUrl(new Uri("https://github.com.evil.io/Cisco-Talos/clamav/releases/download/clamav-1.5.4/x.zip")));
            T.True(!OfficialSources.IsTrustedEngineAssetUrl(new Uri("https://github.com/evil/clamav/releases/download/clamav-1.5.4/x.zip")));
            T.True(OfficialSources.IsTrustedRedirectHost(new Uri("https://release-assets.githubusercontent.com/x"))); T.True(!OfficialSources.IsTrustedRedirectHost(new Uri("https://evil.example/x")));
        });
        T.Add("database: parses CVD header; flags corrupt; main+daily required for 'usable'", () =>
        {
            var d = Directory.CreateTempSubdirectory().FullName;
            string Hdr(string n, int sigs) => ("ClamAV-VDB:01 Jan 2026 00-00 +0000:" + 100 + ":" + sigs + ":90:md5:dsig:builder:1767225600").PadRight(512, '\0');
            File.WriteAllText(Path.Combine(d, "main.cvd"), Hdr("main", 6000000) + "body", Encoding.ASCII);
            var i1 = DatabaseInspector.Inspect(d); T.True(!i1.HasCore, "daily missing"); T.Eq(6000000L, i1.TotalSignatures);
            File.WriteAllText(Path.Combine(d, "daily.cld"), Hdr("daily", 2000) + "body", Encoding.ASCII); T.True(DatabaseInspector.Inspect(d).HasCore);
            File.WriteAllText(Path.Combine(d, "bytecode.cvd"), "garbage"); T.Eq(1, DatabaseInspector.Inspect(d).Corrupt.Count);
            T.True(!DatabaseInspector.Inspect(Path.Combine(d, "nope")).HasCore);
        });
        T.Add("freshclam: percent + network-problem classification", () =>
        {
            T.Eq(45, FreshclamService.TryPercent("Downloading daily-27500.cdiff [ 45%]")); T.True(FreshclamService.TryPercent("no percent here") is null);
            T.True(FreshclamService.LooksLikeNetworkProblem(new[] { "ERROR: Can't connect to port 443 of host database.clamav.net" }));
            T.True(!FreshclamService.LooksLikeNetworkProblem(new[] { "daily.cvd database is up-to-date (version: 27500)" }));
        });
    }

    static string FindResources()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !Directory.Exists(Path.Combine(d.FullName, "src", "ClamAvPortable.App", "Resources"))) d = d.Parent;
        return d is null ? throw new DirectoryNotFoundException("App Resources dir not found") : Path.Combine(d.FullName, "src", "ClamAvPortable.App", "Resources");
    }

    sealed class StubHandler(string location) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        { var m = new HttpResponseMessage(System.Net.HttpStatusCode.Found); m.Headers.Location = new Uri(location); return Task.FromResult(m); }
    }
}
