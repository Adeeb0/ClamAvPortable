namespace ClamAvPortable.Core.Engine;

public static class ScanArgumentBuilder
{
    /// <summary>
    /// Every flag below was confirmed against `clamscan.exe --help` of ClamAV 1.5.4 (docs/FEATURE_MATRIX.md).
    /// Targets are passed only through --file-list, so user paths never become command-line flags.
    /// </summary>
    public static List<string> Build(ScanOptions o, EngineLayout layout, string fileListPath)
    {
        var a = new List<string>
        {
            "--stdout",
            "--database=" + (o.DatabaseOverride ?? layout.DatabaseDir),
            "--cvdcertsdir=" + layout.CertsDir,
            "--tempdir=" + layout.TempDir,
            "--file-list=" + fileListPath,
            "--follow-dir-symlinks=0",   // safe default: never follow links out of the chosen target
            "--follow-file-symlinks=0",
            "--heuristic-alerts=" + (o.HeuristicAlerts ? "yes" : "no"),
            "--scan-archive=" + (o.ScanArchives ? "yes" : "no"),
        };
        if (o.DetectPua) a.Add("--detect-pua=yes");
        if (o.AlertEncrypted) a.Add("--alert-encrypted=yes");
        if (o.AlertMacros) a.Add("--alert-macros=yes");
        if (o.AlertExceedsMax) a.Add("--alert-exceeds-max=yes");
        if (o.MaxFileSizeBytes is { } mf) a.Add("--max-filesize=" + Positive(mf, nameof(o.MaxFileSizeBytes)));
        if (o.MaxScanSizeBytes is { } ms) a.Add("--max-scansize=" + Positive(ms, nameof(o.MaxScanSizeBytes)));
        if (o.MaxRecursion is { } mr) a.Add("--max-recursion=" + Positive(mr, nameof(o.MaxRecursion)));
        if (o.MaxScanTimeMs is { } mt) a.Add("--max-scantime=" + Positive(mt, nameof(o.MaxScanTimeMs)));

        switch (o.Action)
        {
            case DetectionAction.ReportOnly: break;
            case DetectionAction.Move:
            case DetectionAction.Copy:
                if (string.IsNullOrWhiteSpace(o.ActionDirectory))
                    throw new ArgumentException("Move/Copy requires an action directory.");
                a.Add((o.Action == DetectionAction.Move ? "--move=" : "--copy=") + Path.GetFullPath(o.ActionDirectory));
                break;
            case DetectionAction.Remove:
                if (!o.ConfirmedRemove) throw new ArgumentException("Remove requires explicit confirmation.");
                a.Add("--remove=yes");
                break;
        }
        return a;
    }

    private static long Positive(long v, string name) =>
        v > 0 ? v : throw new ArgumentOutOfRangeException(name, "must be > 0");
}
