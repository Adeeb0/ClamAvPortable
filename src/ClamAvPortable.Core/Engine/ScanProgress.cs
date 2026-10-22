namespace ClamAvPortable.Core.Engine;

public enum ScanPhase { Idle, Enumerating, Initializing, Scanning, Finalizing, Done }
public sealed record ScanFileEntry(string Path, long Size);
public sealed record ProgressSnapshot(ScanPhase Phase, int FilesProcessed, int FilesTotal, long BytesProcessed, long BytesTotal,
    double? Percent, TimeSpan Elapsed, TimeSpan? Eta, string? CurrentFile);

/// <summary>
/// clamscan 1.5.4 has NO progress option. Truthful progress is derived from a pre-enumerated file list we hand to
/// clamscan (--file-list): it scans in list order and prints one result line per top-level file.
/// Percent = bytes of completed files / total bytes (denominator is measured, not invented).
/// ETA is withheld (null) until the sample is large enough to be defensible.
/// </summary>
public sealed class ScanProgressTracker
{
    public const double MinSecondsForEta = 5;
    public const int MinFilesForEta = 10;
    public const double MinFractionForEta = 0.02;

    private readonly IReadOnlyList<ScanFileEntry> _files;
    private readonly Func<DateTime> _now;
    private DateTime _start, _firstResult;
    private int _index, _processed, _mismatches;
    private long _bytes;
    private ScanPhase _phase = ScanPhase.Idle;
    private readonly long _total;

    public int Mismatches => _mismatches;

    public ScanProgressTracker(IReadOnlyList<ScanFileEntry> files, Func<DateTime>? now = null)
    {
        _files = files; _now = now ?? (() => DateTime.UtcNow); _total = files.Sum(f => f.Size);
    }

    public void StartEngine() { _start = _now(); _phase = ScanPhase.Initializing; }   // DB load happens here
    public void Finish() => _phase = ScanPhase.Done;
    public void Finalizing() => _phase = ScanPhase.Finalizing;

    /// <summary>Feed the path printed on a result line (OK / FOUND / ERROR).</summary>
    public void OnResult(string printedPath)
    {
        if (_phase == ScanPhase.Initializing) { _phase = ScanPhase.Scanning; _firstResult = _now(); }
        if (_index < _files.Count)
        {
            var norm = ScanOutputParser.NormalizePath(printedPath);
            if (ScanOutputParser.NormalizePath(_files[_index].Path) != norm)
            {
                int found = -1;
                for (int j = _index + 1; j < Math.Min(_files.Count, _index + 64); j++)
                    if (ScanOutputParser.NormalizePath(_files[j].Path) == norm) { found = j; break; }
                if (found >= 0) _index = found;
                else if (!LooksDecodable(printedPath)) { /* console code page mangled the name: trust list order */ }
                else _mismatches++;
            }
            _bytes += _files[_index].Size; _index++;
        }
        _processed++;
    }

    private static bool LooksDecodable(string s) => s.All(c => c < 128 && c != '?');

    public ProgressSnapshot Snapshot()
    {
        var elapsed = _phase == ScanPhase.Idle ? TimeSpan.Zero : _now() - _start;
        double? pct = null;
        if (_phase is ScanPhase.Scanning or ScanPhase.Finalizing or ScanPhase.Done)
            pct = _total > 0 ? 100.0 * _bytes / _total : (_files.Count > 0 ? 100.0 * _processed / _files.Count : 100);
        if (_phase == ScanPhase.Done) pct = 100;

        TimeSpan? eta = null;
        if (_phase == ScanPhase.Scanning && _total > 0 && _bytes > 0)
        {
            var scanning = (_now() - _firstResult).TotalSeconds;
            if (scanning >= MinSecondsForEta && _processed >= MinFilesForEta && (double)_bytes / _total >= MinFractionForEta)
                eta = TimeSpan.FromSeconds(scanning * (_total - _bytes) / _bytes);
        }
        var current = _phase == ScanPhase.Scanning && _index < _files.Count ? _files[_index].Path : null;
        return new(_phase, _processed, _files.Count, _bytes, _total, pct, elapsed, eta, current);
    }
}
