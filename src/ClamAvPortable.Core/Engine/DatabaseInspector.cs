using System.Text;

namespace ClamAvPortable.Core.Engine;

public sealed record CvdHeader(string File, string BuildTime, int Version, long Signatures, int FLevel, string Builder, DateTime? BuildUtc);
public sealed record DatabaseInfo(IReadOnlyList<CvdHeader> Headers, IReadOnlyList<string> Corrupt, bool HasCore, DateTime? LastWriteUtc, long TotalSignatures);

public static class DatabaseInspector
{
    /// <summary>CVD/CLD files start with a 512-byte ASCII header: ClamAV-VDB:time:version:sigs:f-level:md5:dsig:builder:stime</summary>
    public static CvdHeader? ParseHeader(string file)
    {
        try
        {
            using var fs = File.OpenRead(file);
            var buf = new byte[512];
            if (fs.Read(buf, 0, 512) < 512) return null;
            var f = Encoding.ASCII.GetString(buf).TrimEnd('\0', ' ').Split(':');
            if (f.Length < 8 || f[0] != "ClamAV-VDB") return null;
            if (!int.TryParse(f[2], out var ver) || !long.TryParse(f[3], out var sigs) || !int.TryParse(f[4], out var fl)) return null;
            DateTime? utc = f.Length > 8 && long.TryParse(f[8], out var st) ? DateTimeOffset.FromUnixTimeSeconds(st).UtcDateTime : null;
            return new(Path.GetFileName(file), f[1], ver, sigs, fl, f[7], utc);
        }
        catch (IOException) { return null; }
    }

    public static DatabaseInfo Inspect(string dir)
    {
        var headers = new List<CvdHeader>(); var corrupt = new List<string>(); DateTime? last = null;
        if (Directory.Exists(dir))
            foreach (var f in Directory.EnumerateFiles(dir).Where(x => x.EndsWith(".cvd", StringComparison.OrdinalIgnoreCase) || x.EndsWith(".cld", StringComparison.OrdinalIgnoreCase)))
            {
                var h = ParseHeader(f);
                if (h is null) corrupt.Add(Path.GetFileName(f)); else headers.Add(h);
                var w = File.GetLastWriteTimeUtc(f); if (last is null || w > last) last = w;
            }
        bool Has(string n) => headers.Any(h => h.File.StartsWith(n, StringComparison.OrdinalIgnoreCase));
        return new(headers, corrupt, Has("main.") && Has("daily."), last, headers.Sum(h => h.Signatures));
    }
}
