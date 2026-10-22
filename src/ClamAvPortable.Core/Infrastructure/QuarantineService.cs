using System.Security.Cryptography;
using System.Text.Json;

namespace ClamAvPortable.Core.Infrastructure;

public sealed record QuarantineEntry(string Id, string OriginalPath, string Signature, string Sha256, long Size, DateTime QuarantinedUtc);

/// <summary>
/// GUI-side quarantine (chosen over clamscan --move, which copies NTFS alternate data streams and failed with
/// "Error: 50" in testing; exFAT/FAT32 USB drives have no ADS either). Security model:
///  * stored under a random GUID name + ".quarantine" (no attacker-controlled name => no traversal, not directly runnable)
///  * SHA-256 recorded and re-verified on restore; cross-volume moves verify the copy before the source is deleted
///  * restore never overwrites an existing file; nothing is ever deleted unless the caller asks
/// Limitation: files are NOT encrypted/defanged — other AV (e.g. Microsoft Defender) may flag or remove them.
/// </summary>
public static class QuarantineService
{
    private static readonly JsonSerializerOptions Opt = new() { WriteIndented = true };
    private static string Blob(string dir, string id) => Path.Combine(dir, id + ".quarantine");
    private static string Meta(string dir, string id) => Path.Combine(dir, id + ".json");

    public static string Sha256Of(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    public static QuarantineEntry Quarantine(string dir, string source, string signature)
    {
        var src = Path.GetFullPath(source);
        if (!File.Exists(src)) throw new FileNotFoundException("Source file not found.", src);
        if (PathSafety.IsSameOrInside(dir, src)) throw new InvalidOperationException("File is already inside the quarantine folder.");
        Directory.CreateDirectory(dir);

        var id = Guid.NewGuid().ToString("N");
        var sha = Sha256Of(src); var size = new FileInfo(src).Length;
        var dest = Blob(dir, id);
        bool sameVolume = string.Equals(Path.GetPathRoot(src), Path.GetPathRoot(Path.GetFullPath(dir)), StringComparison.OrdinalIgnoreCase);
        if (sameVolume) File.Move(src, dest);
        else
        {
            File.Copy(src, dest);
            if (Sha256Of(dest) != sha) { File.Delete(dest); throw new IOException("Copy verification failed; original left untouched."); }
            File.Delete(src);
        }
        var e = new QuarantineEntry(id, src, signature, sha, size, DateTime.UtcNow);
        File.WriteAllText(Meta(dir, id), JsonSerializer.Serialize(e, Opt));
        return e;
    }

    public static IReadOnlyList<QuarantineEntry> List(string dir)
    {
        if (!Directory.Exists(dir)) return Array.Empty<QuarantineEntry>();
        var res = new List<QuarantineEntry>();
        foreach (var f in Directory.EnumerateFiles(dir, "*.json"))
        {
            try { if (JsonSerializer.Deserialize<QuarantineEntry>(File.ReadAllText(f)) is { } e && File.Exists(Blob(dir, e.Id))) res.Add(e); }
            catch (JsonException) { /* ignore foreign/corrupt sidecar */ }
        }
        return res.OrderByDescending(e => e.QuarantinedUtc).ToList();
    }

    /// <summary>Restore to <paramref name="destination"/> (default: original path). Refuses to overwrite and refuses a modified blob.</summary>
    public static string Restore(string dir, QuarantineEntry e, string? destination = null)
    {
        var blob = Blob(dir, e.Id);
        if (!File.Exists(blob)) throw new FileNotFoundException("Quarantined file missing.", blob);
        if (Sha256Of(blob) != e.Sha256) throw new InvalidDataException("Quarantined file was modified; refusing to restore.");
        var dest = Path.GetFullPath(destination ?? e.OriginalPath);
        if (File.Exists(dest)) throw new IOException("Destination already exists; refusing to overwrite.");
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        File.Move(blob, dest); File.Delete(Meta(dir, e.Id));
        return dest;
    }

    public static void DeletePermanently(string dir, QuarantineEntry e)
    {
        if (File.Exists(Blob(dir, e.Id))) File.Delete(Blob(dir, e.Id));
        if (File.Exists(Meta(dir, e.Id))) File.Delete(Meta(dir, e.Id));
    }
}
