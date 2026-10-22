namespace ClamAvPortable.Core.Updates;

public sealed record EngineCheck(ReleaseVersion? Installed, ReleaseVersion? Latest, bool UpdateAvailable, string? Error);

public static class EngineUpdateChecker
{
    /// <summary>
    /// Reads only the redirect target of github.com/.../releases/latest (no body parsed, nothing executed). The tag is accepted only if
    /// the redirect stays on the official repo path. Check-only: download/verify/install is intentionally separate and fails closed.
    /// </summary>
    public static async Task<EngineCheck> CheckAsync(string installedVersionText, HttpMessageHandler? handler, CancellationToken ct)
    {
        ReleaseVersion.TryParse(installedVersionText, out var inst);
        try
        {
            using var http = handler is null ? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) : new HttpClient(handler);
            http.Timeout = TimeSpan.FromSeconds(20);
            using var req = new HttpRequestMessage(HttpMethod.Head, OfficialSources.EngineReleasesLatest);
            req.Headers.UserAgent.ParseAdd("ClamAvPortable-GUI");
            using var res = await http.SendAsync(req, ct).ConfigureAwait(false);
            var loc = res.Headers.Location;
            if (loc is null) return new(inst, null, false, $"Unexpected response {(int)res.StatusCode}.");
            if (!loc.IsAbsoluteUri) loc = new Uri(new Uri(OfficialSources.EngineReleasesLatest), loc);
            const string prefix = "/Cisco-Talos/clamav/releases/tag/clamav-";
            if (loc.Scheme != Uri.UriSchemeHttps || !loc.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) || !loc.AbsolutePath.StartsWith(prefix, StringComparison.Ordinal))
                return new(inst, null, false, "Redirect left the official repository; ignoring.");
            if (!ReleaseVersion.TryParse(loc.AbsolutePath[(prefix.Length - "clamav-".Length)..], out var latest))
                return new(inst, null, false, "Could not parse release tag.");
            return new(inst, latest, inst is not null && latest.CompareTo(inst) > 0, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { return new(inst, null, false, "Network error: " + ex.Message); }
    }
}
