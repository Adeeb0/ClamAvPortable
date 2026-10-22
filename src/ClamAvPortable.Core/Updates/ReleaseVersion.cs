using System.Text.RegularExpressions;

namespace ClamAvPortable.Core.Updates;

public sealed record ReleaseVersion(int Major, int Minor, int Patch, string? Pre) : IComparable<ReleaseVersion>
{
    private static readonly Regex Rx = new(@"^(?:clamav-|v)?(?<a>\d+)\.(?<b>\d+)(?:\.(?<c>\d+))?(?:-(?<p>[0-9A-Za-z.\-]+))?$", RegexOptions.Compiled);

    public static bool TryParse(string? s, out ReleaseVersion v)
    {
        v = default!;
        if (s is null || Rx.Match(s.Trim()) is not { Success: true } m) return false;
        v = new(int.Parse(m.Groups["a"].Value), int.Parse(m.Groups["b"].Value),
                m.Groups["c"].Success ? int.Parse(m.Groups["c"].Value) : 0, m.Groups["p"].Success ? m.Groups["p"].Value : null);
        return true;
    }

    /// <summary>A pre-release (rc/beta) sorts below its final release.</summary>
    public int CompareTo(ReleaseVersion? o)
    {
        if (o is null) return 1;
        var c = Major.CompareTo(o.Major); if (c != 0) return c;
        c = Minor.CompareTo(o.Minor); if (c != 0) return c;
        c = Patch.CompareTo(o.Patch); if (c != 0) return c;
        if (Pre is null && o.Pre is null) return 0;
        if (Pre is null) return 1;
        if (o.Pre is null) return -1;
        return string.CompareOrdinal(Pre, o.Pre);
    }
    public override string ToString() => $"{Major}.{Minor}.{Patch}" + (Pre is null ? "" : "-" + Pre);
}

public static class OfficialSources
{
    public const string EngineReleasesLatest = "https://github.com/Cisco-Talos/clamav/releases/latest";

    /// <summary>Exact asset name for the Windows x64 ZIP; platform/arch cannot be spoofed by a similarly named file.</summary>
    public static string EngineZipName(ReleaseVersion v) => $"clamav-{v}.win.x64.zip";

    public static Uri EngineZipUrl(ReleaseVersion v) =>
        new($"https://github.com/Cisco-Talos/clamav/releases/download/clamav-{v}/{EngineZipName(v)}");

    /// <summary>Allow only https://github.com/Cisco-Talos/clamav/releases/download/... (redirect targets are re-checked by the caller).</summary>
    public static bool IsTrustedEngineAssetUrl(Uri u) =>
        u.Scheme == Uri.UriSchemeHttps && u.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase)
        && u.AbsolutePath.StartsWith("/Cisco-Talos/clamav/releases/download/clamav-", StringComparison.Ordinal);

    /// <summary>Hosts GitHub legitimately redirects release downloads to.</summary>
    public static bool IsTrustedRedirectHost(Uri u) =>
        u.Scheme == Uri.UriSchemeHttps &&
        (u.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
         u.Host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase));
}
