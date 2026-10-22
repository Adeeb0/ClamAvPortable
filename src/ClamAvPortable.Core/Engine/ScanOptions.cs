namespace ClamAvPortable.Core.Engine;

public enum DetectionAction { ReportOnly, Move, Copy, Remove }

public sealed record ScanOptions
{
    public IReadOnlyList<string> Targets { get; init; } = Array.Empty<string>();
    public DetectionAction Action { get; init; } = DetectionAction.ReportOnly;
    /// <summary>Required for Move/Copy. Must not overlap scan targets (see PathSafety.ValidateQuarantine).</summary>
    public string? ActionDirectory { get; init; }
    /// <summary>Remove deletes files. Refused unless the UI set this after an explicit confirmation.</summary>
    public bool ConfirmedRemove { get; init; }
    public bool ScanArchives { get; init; } = true;
    public bool HeuristicAlerts { get; init; } = true;
    public bool DetectPua { get; init; }
    public bool AlertEncrypted { get; init; }
    public bool AlertMacros { get; init; }
    public bool AlertExceedsMax { get; init; }
    public long? MaxFileSizeBytes { get; init; }
    public long? MaxScanSizeBytes { get; init; }
    public int? MaxRecursion { get; init; }
    public int? MaxScanTimeMs { get; init; }
    public IReadOnlyList<string> ExcludeFileRegex { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ExcludeDirRegex { get; init; } = Array.Empty<string>();
    /// <summary>Test seam: scan with this signature file/dir instead of the portable database dir.</summary>
    public string? DatabaseOverride { get; init; }
}
