namespace ClamAvPortable.Core.Engine;

/// <summary>Locates the official ClamAV Windows package files (kept in upstream layout under engine/).</summary>
public sealed record EngineLayout(string EngineDir, string DatabaseDir, string TempDir,
                                  string? LauncherFileName = null, IReadOnlyList<string>? LauncherArgs = null)
{
    public string ClamScanExe => Path.Combine(EngineDir, "clamscan.exe");
    public string FreshclamExe => Path.Combine(EngineDir, "freshclam.exe");
    public string SigtoolExe => Path.Combine(EngineDir, "sigtool.exe");
    public string CertsDir => Path.Combine(EngineDir, "certs");

    /// <summary>Test seam only: lets integration tests run the real .exe through Wine on Linux. Null on Windows.</summary>
    public ProcessLaunch Launch(string exe, IEnumerable<string> args, string? cwd = null)
    {
        var list = new List<string>();
        string file = exe;
        if (LauncherFileName is not null)
        {
            file = LauncherFileName;
            if (LauncherArgs is not null) list.AddRange(LauncherArgs);
            list.Add(exe);
        }
        list.AddRange(args);
        return new ProcessLaunch(file, list, cwd ?? EngineDir);
    }

    public IReadOnlyList<string> MissingFiles()
    {
        var need = new[] { ClamScanExe, FreshclamExe, Path.Combine(EngineDir, "libclamav.dll"), Path.Combine(CertsDir, "clamav.crt") };
        return need.Where(f => !File.Exists(f)).ToList();
    }
}
