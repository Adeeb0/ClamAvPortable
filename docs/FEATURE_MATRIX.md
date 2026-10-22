# Feature matrix (flags confirmed against `clamscan.exe 1.5.4 --help`)
Status: ✅ implemented+tested vs real engine · 🟡 implemented in code, not runnable here · ⛔ not offered (reason)

| Feature | Engine mechanism | Status |
|---|---|---|
| Quick / Full / Custom / Removable profiles | We enumerate targets, pass `--file-list` | ✅ engine path tested; 🟡 profile target resolution (WPF) |
| Single file, folder (recursive), multi-select | enumerator + `--file-list` | ✅ |
| Real progress % | **No native option**; byte-weighted from pre-enumerated list + per-file result lines | ✅ unit + real-engine |
| ETA | Only after ≥5 s, ≥10 files, ≥2 % bytes; DB-load time excluded; else "unavailable" | ✅ unit |
| Cancel | Kill process tree | ✅ real engine (no orphan) |
| Pause/Resume | no safe mechanism | ⛔ not offered |
| Archive scanning, limits | `--scan-archive`, `--max-filesize/-scansize/-recursion/-scantime` | ✅ args; limits visible in docs |
| PUA | `--detect-pua=yes` | ✅ args (🟡 UI) |
| Heuristics | `--heuristic-alerts` | ✅ args |
| Macros / encrypted alerts / exceeds-max | `--alert-macros/-encrypted/-exceeds-max` | ✅ args |
| Exclusions | .NET regex applied while enumerating (so progress denominator matches) | ✅ |
| Symlinks | `--follow-*-symlinks=0` + reparse points skipped | ✅ |
| Report-only (default) | no action flag | ✅ |
| Quarantine | **GUI-side** hash-verified move + sidecar (engine `--move` rejected) | ✅ real files |
| Remove | `--remove=yes` only with explicit `ConfirmedRemove`; **not exposed in UI** | ✅ guard tested |
| Reports TXT/CSV | ReportWriter (CSV formula-injection guard) | ✅ |
| Database update | `freshclam.exe` via flags `--datadir --cvdcertsdir --config-file` | 🟡 failure path tested offline; **success path untested (no network)** |
| Engine update check | official redirect, repo-pinned | ✅ (stubbed HTTP) ; install ⛔ (needs pinned key) |
| GUI update | none invented; disabled unless feed configured | ⛔ by design |
| Multithreaded scan | clamscan is single-process; clamd is multithreaded | ⛔ clamd not integrated |
| Memory scan `--memory/--kill/--unload` | exists in help; needs admin | ⛔ not exposed |
| English / Arabic + RTL | XAML dictionaries, `AppFlowDirection` | ✅ key parity; 🟡 rendering |
