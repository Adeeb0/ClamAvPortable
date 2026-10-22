# Architecture
```
WPF (Views, XAML) ── ViewModels (MVVM) ── Core (net8.0, no dependencies)
                                           ├─ Engine: ProcessRunner, ClamScanService, ScanArgumentBuilder,
                                           │          ScanOutputParser, ScanProgressTracker, FileEnumerator,
                                           │          FreshclamService, DatabaseInspector, ExitCodes
                                           ├─ Infrastructure: PortablePaths, PathSafety, SettingsStore,
                                           │          QuarantineService, ReportWriter, OperationGate
                                           └─ Updates: ReleaseVersion, OfficialSources, EngineUpdateChecker, PgpSignatureVerifier
```
* Core has zero NuGet dependencies and no UI types, so it is buildable/testable anywhere.
* Engine is an **external process** (official binaries); no fake scanner.
* Scan flow: preflight → enumerate (denominator) → write UTF-8 file list → `clamscan --file-list` → parse lines → progress/findings → exit-code interpretation → report.
* One operation at a time (`OperationGate`).
* Two windows only: Main, Settings.
* Deviation from the brief's interface names (`IClamAvScanner`…): static services were chosen to keep the surface small; interfaces can be added where a second implementation exists.
