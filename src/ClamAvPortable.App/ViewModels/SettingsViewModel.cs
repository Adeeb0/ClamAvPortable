using System.Collections.ObjectModel;
using System.Windows;
using ClamAvPortable.App.Infrastructure;
using ClamAvPortable.Core.Engine;
using ClamAvPortable.Core.Infrastructure;
using ClamAvPortable.Core.Updates;

namespace ClamAvPortable.App.ViewModels;

public sealed class SettingsViewModel : ObservableObject
{
    private CancellationTokenSource? _cts;
    public ObservableCollection<string> Log { get; } = new();
    public AppSettings S => Services.Settings;

    public bool IsArabic { get => S.Language == "ar"; set { if (value) SetLang("ar"); } }
    public bool IsEnglish { get => S.Language == "en"; set { if (value) SetLang("en"); } }
    private void SetLang(string l) { S.Language = l; Loc.Apply(l); Services.SaveSettings(); Raise(nameof(IsArabic)); Raise(nameof(IsEnglish)); }

    public bool ActionAsk { get => S.DetectionAction == "Move"; set { S.DetectionAction = value ? "Move" : "ReportOnly"; Raise(); } }
    public bool DetectPua { get => S.DetectPua; set { S.DetectPua = value; Raise(); } }
    public bool AlertMacros { get => S.AlertMacros; set { S.AlertMacros = value; Raise(); } }
    public bool AlertEncrypted { get => S.AlertEncrypted; set { S.AlertEncrypted = value; Raise(); } }
    public string ExcludeText { get => string.Join("\n", S.ExcludeFileRegex); set { S.ExcludeFileRegex = value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(); Raise(); } }
    public string DataFolder => Services.Paths.DataDir;

    private string _dbStatus = ""; public string DbStatus { get => _dbStatus; set => Set(ref _dbStatus, value); }
    private double _pct; public double Percent { get => _pct; set => Set(ref _pct, value); }
    private bool _busy; public bool IsBusy { get => _busy; set { Set(ref _busy, value); Raise(nameof(NotBusy)); } }
    public bool NotBusy => !IsBusy;
    private string _engineStatus = ""; public string EngineStatus { get => _engineStatus; set => Set(ref _engineStatus, value); }
    public string GuiStatus => string.IsNullOrWhiteSpace(S.GuiReleaseFeedUrl) ? Loc.Get("GuiUpdatesDisabled") : S.GuiReleaseFeedUrl!;

    public RelayCommand UpdateDbCommand { get; }
    public RelayCommand CheckEngineCommand { get; }
    public RelayCommand CloseCommand { get; }

    public SettingsViewModel()
    {
        UpdateDbCommand = new(_ => UpdateDbAsync(), _ => NotBusy);
        CheckEngineCommand = new(_ => CheckEngineAsync(), _ => NotBusy);
        CloseCommand = new(w => { Services.SaveSettings(); (w as Window)?.Close(); });
    }

    private async Task UpdateDbAsync()
    {
        using var gate = Services.Gate.TryEnter("db-update");
        if (gate is null) { DbStatus = Loc.Get("Busy"); return; }
        IsBusy = true; Log.Clear(); DbStatus = Loc.Get("UpdateRunning"); _cts = new();
        var l = Services.Layout(); var conf = Path.Combine(Services.Paths.ConfigDir, "freshclam.conf");
        var prog = new Progress<(int? percent, string line)>(p => { Log.Add(p.line); if (p.percent is { } n) Percent = n; });
        var r = await FreshclamService.RunAsync(l, conf, Path.Combine(Services.Paths.LogsDir, "freshclam.log"), prog, _cts.Token);
        DbStatus = r.Outcome == UpdateOutcome.Success ? Loc.Get("UpdateSucceeded") : (r.NetworkProblem ? Loc.Get("UpdateNetwork") : Loc.Get("UpdateFailed"));
        IsBusy = false; Percent = 0;
    }

    private async Task CheckEngineAsync()
    {
        IsBusy = true;
        var l = Services.Layout(); var lines = new List<string>();
        if (File.Exists(l.ClamScanExe)) await ProcessRunner.RunAsync(l.Launch(l.ClamScanExe, new[] { "--version" }), lines.Add, lines.Add, CancellationToken.None, TimeSpan.FromSeconds(20));
        var installed = (lines.FirstOrDefault() ?? "").Replace("ClamAV ", "").Split('/')[0];
        var c = await EngineUpdateChecker.CheckAsync(installed, null, CancellationToken.None);
        EngineStatus = c.Error is not null ? c.Error : c.UpdateAvailable ? Loc.Format("EngineNewer", c.Latest!) : Loc.Get("EngineUpToDate");
        IsBusy = false;
    }
}
