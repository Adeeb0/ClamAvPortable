using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using ClamAvPortable.App.Infrastructure;
using ClamAvPortable.App.Views;
using ClamAvPortable.Core.Engine;
using ClamAvPortable.Core.Infrastructure;
using Microsoft.Win32;

namespace ClamAvPortable.App.ViewModels;

public sealed class FindingRow : ObservableObject
{
    public string Path { get; init; } = ""; public string Signature { get; init; } = "";
    private string _action = ""; public string Action { get => _action; set => Set(ref _action, value); }
    private bool _sel; public bool IsSelected { get => _sel; set => Set(ref _sel, value); }
}

public sealed class MainViewModel : ObservableObject
{
    private CancellationTokenSource? _cts; private ScanResult? _last;
    public ObservableCollection<string> Targets { get; } = new();
    public ObservableCollection<FindingRow> Findings { get; } = new();
    public string[] ProfileKeys { get; } = { "ProfileQuick", "ProfileFull", "ProfileCustom", "ProfileRemovable" };

    private int _profile; public int Profile { get => _profile; set { if (Set(ref _profile, value)) { Raise(nameof(IsCustom)); LoadProfileTargets(); } } }
    public bool IsCustom => Profile == 2;
    private string _status = ""; public string StatusText { get => _status; private set => Set(ref _status, value); }
    private double _pct; public double Percent { get => _pct; private set => Set(ref _pct, value); }
    private bool _indet; public bool IsIndeterminate { get => _indet; private set => Set(ref _indet, value); }
    private string _eta = ""; public string EtaText { get => _eta; private set => Set(ref _eta, value); }
    private string _elapsed = "00:00:00"; public string ElapsedText { get => _elapsed; private set => Set(ref _elapsed, value); }
    private string _files = "0 / 0"; public string FilesText { get => _files; private set => Set(ref _files, value); }
    private int _threats; public int ThreatCount { get => _threats; private set => Set(ref _threats, value); }
    private int _issues; public int IssueCount { get => _issues; private set => Set(ref _issues, value); }
    private string _db = ""; public string DbText { get => _db; private set => Set(ref _db, value); }
    private string _engine = ""; public string EngineText { get => _engine; private set => Set(ref _engine, value); }
    private bool _scanning; public bool IsScanning { get => _scanning; private set { if (Set(ref _scanning, value)) Raise(nameof(NotScanning)); } }
    public bool NotScanning => !IsScanning;

    public RelayCommand StartCommand { get; }
    public RelayCommand CancelCommand { get; }
    public RelayCommand AddFilesCommand { get; }
    public RelayCommand AddFolderCommand { get; }
    public RelayCommand ClearCommand { get; }
    public RelayCommand SettingsCommand { get; }
    public RelayCommand QuarantineCommand { get; }
    public RelayCommand OpenReportsCommand { get; }

    public MainViewModel()
    {
        StartCommand = new(_ => StartAsync(), _ => !IsScanning);
        CancelCommand = new(_ => _cts?.Cancel(), _ => IsScanning);
        AddFilesCommand = new(_ => { var d = new OpenFileDialog { Multiselect = true }; if (d.ShowDialog() == true) foreach (var f in d.FileNames) AddTarget(f); });
        AddFolderCommand = new(_ => { var d = new OpenFolderDialog { Multiselect = true }; if (d.ShowDialog() == true) foreach (var f in d.FolderNames) AddTarget(f); });
        ClearCommand = new(_ => Targets.Clear());
        SettingsCommand = new(_ => { new SettingsWindow { Owner = Application.Current.MainWindow, DataContext = new SettingsViewModel() }.ShowDialog(); RefreshStatus(); });
        QuarantineCommand = new(_ => QuarantineSelected(), _ => Findings.Any(f => f.IsSelected));
        OpenReportsCommand = new(_ => Process.Start(new ProcessStartInfo(Services.Paths.ReportsDir) { UseShellExecute = true }));
        StatusText = Loc.Get("StatusIdle");
        Profile = Services.Settings.DefaultProfile switch { "Full" => 1, "Custom" => 2, "Removable" => 3, _ => 0 };
        RefreshStatus();
        _ = LoadEngineVersionAsync();
    }

    private void AddTarget(string p) { if (!Targets.Contains(p)) Targets.Add(p); }

    private void LoadProfileTargets()
    {
        if (IsScanning) return;
        if (Profile == 2) return;                                     // custom: user-managed
        Targets.Clear();
        IEnumerable<string> t = Profile switch
        {
            0 => new[] { Environment.SpecialFolder.UserProfile }.Select(Environment.GetFolderPath).SelectMany(u => new[] { "Downloads", "Desktop", "Documents" }.Select(s => Path.Combine(u, s))).Append(Path.GetTempPath()),
            1 => DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName),
            _ => DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).Select(d => d.RootDirectory.FullName),
        };
        foreach (var x in t.Where(Directory.Exists)) Targets.Add(x);   // the exact list is shown to the user; nothing implicit
    }

    public void RefreshStatus()
    {
        var l = Services.Layout(); var miss = l.MissingFiles();
        var db = DatabaseInspector.Inspect(l.DatabaseDir);
        DbText = miss.Count > 0 ? Loc.Get("EngineMissing")
               : !db.HasCore ? Loc.Get("DatabaseMissing")
               : Loc.Format("DatabaseOk", db.TotalSignatures.ToString("N0"), db.LastWriteUtc?.ToLocalTime().ToString("g") ?? "?");
        if (Services.StartupProblems.Count > 0) DbText += "  |  " + Services.StartupProblems[0];
        StatusText = Loc.Get("StatusIdle");
    }

    private async Task LoadEngineVersionAsync()
    {
        var l = Services.Layout(); if (!File.Exists(l.ClamScanExe)) { EngineText = "—"; return; }
        var lines = new List<string>();
        await ProcessRunner.RunAsync(l.Launch(l.ClamScanExe, new[] { "--version" }), lines.Add, lines.Add, CancellationToken.None, TimeSpan.FromSeconds(20));
        EngineText = lines.FirstOrDefault() ?? "—";
    }

    private async Task StartAsync()
    {
        using var gate = Services.Gate.TryEnter("scan");
        if (gate is null) { MessageBox.Show(Loc.Get("Busy")); return; }
        var s = Services.Settings; Findings.Clear(); _last = null; ThreatCount = IssueCount = 0;
        IsScanning = true; _cts = new CancellationTokenSource();
        var opts = new ScanOptions { Targets = Targets.ToList(), DetectPua = s.DetectPua, AlertMacros = s.AlertMacros, AlertEncrypted = s.AlertEncrypted, ExcludeFileRegex = s.ExcludeFileRegex, ExcludeDirRegex = s.ExcludeDirRegex };
        var progress = new Progress<ProgressSnapshot>(Show);
        try
        {
            _last = await ClamScanService.RunAsync(opts, Services.Layout(), progress,
                f => Application.Current.Dispatcher.Invoke(() => { Findings.Add(new FindingRow { Path = f.Path, Signature = f.Signature, Action = "—" }); ThreatCount = Findings.Count; }), _cts.Token);
            ShowOutcome(_last); WriteReports(_last, opts);
        }
        catch (OperationCanceledException) { StatusText = Loc.Get("StatusCancelled"); }
        finally { IsScanning = false; IsIndeterminate = false; _cts.Dispose(); _cts = null; }
    }

    private void Show(ProgressSnapshot p)
    {
        StatusText = Loc.Get(p.Phase switch { ScanPhase.Enumerating => "StatusEnumerating", ScanPhase.Initializing => "StatusInitializing", ScanPhase.Scanning => "StatusScanning", ScanPhase.Finalizing => "StatusFinalizing", _ => "StatusIdle" });
        IsIndeterminate = p.Percent is null;                         // never fake a determinate bar
        Percent = p.Percent ?? 0;
        FilesText = p.FilesTotal > 0 ? $"{p.FilesProcessed:N0} / {p.FilesTotal:N0}" : "—";
        ElapsedText = p.Elapsed.ToString(@"hh\:mm\:ss");
        EtaText = p.Eta is { } e ? e.ToString(@"hh\:mm\:ss") : Loc.Get(p.Phase == ScanPhase.Scanning ? "EtaCalculating" : "EtaUnavailable");
        IssueCount = Math.Max(IssueCount, 0);
    }

    private void ShowOutcome(ScanResult r)
    {
        StatusText = Loc.Get(r.Outcome switch { ScanOutcome.Clean => "StatusClean", ScanOutcome.InfectedFound => "StatusInfected", ScanOutcome.Cancelled => "StatusCancelled", _ => "StatusError" });
        if (r.PreflightFailure is not null) StatusText += ": " + r.PreflightFailure;
        IssueCount = r.Issues.Count; ThreatCount = r.Findings.Count; EtaText = "—";
        if (r.Outcome is ScanOutcome.Clean or ScanOutcome.InfectedFound) Percent = 100;
    }

    private void WriteReports(ScanResult r, ScanOptions o)
    {
        try
        {
            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss"); var dir = Services.Paths.ReportsDir;
            var db = DatabaseInspector.Inspect(Services.Layout().DatabaseDir);
            File.WriteAllText(Path.Combine(dir, $"scan-{stamp}.txt"), ReportWriter.BuildText(r, EngineText, $"{db.TotalSignatures} signatures", o.Targets));
            File.WriteAllText(Path.Combine(dir, $"scan-{stamp}.csv"), ReportWriter.BuildCsv(r.Findings));
        }
        catch (IOException) { /* reporting must never fail the scan result */ }
    }

    private void QuarantineSelected()
    {
        var sel = Findings.Where(f => f.IsSelected).ToList();
        if (MessageBox.Show(Loc.Get("QuarantineConfirm"), Loc.Get("AppTitle"), MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        foreach (var f in sel)
        {
            try { QuarantineService.Quarantine(Services.Paths.QuarantineDir, f.Path, f.Signature); f.Action = "Quarantined"; f.IsSelected = false; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { f.Action = ex.Message; }
        }
    }
}
