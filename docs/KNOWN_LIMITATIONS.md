# Known limitations (honest list)
1. **The WPF app has never been compiled or run.** The authoring sandbox had no Windows host and no NuGet access (the WindowsDesktop targeting pack is NuGet-only). Expect compile fixes and layout tuning on first build.
2. **Unicode (Arabic) paths on native Windows are unverified.** Verified only under Wine with UTF-8 locale. ClamAV 1.5 release notes mention improved UTF-8 filename handling on Windows (secondary source). If the console code page mangles names, the tracker falls back to list order, but the engine's *input* encoding of `--file-list` is untested on Windows.
3. **clamscan stdout buffering when piped** may delay per-file lines on Windows (not observable under Wine) ⇒ progress could advance in bursts.
4. **Database update success path never run** (no access to `database.clamav.net`). Only the failure classification was tested.
5. **Engine update install is not implemented**; check-only. PGP verification code works (tested with gpg-made keys) but the official ClamAV key is not pinned ⇒ verification fails closed.
6. **GUI self-update not implemented** (no feed exists).
7. Engine `--move`/`--copy` fail where ADS copy is unsupported (observed on Wine); GUI uses its own quarantine. Quarantined files are not encrypted; other AV may react.
8. Archives: only top-level files are counted for progress; nested content is scanned by the engine but not counted. Encrypted/oversized archives are skipped unless alerts are enabled.
9. Not real-time protection; not a Defender replacement; clamscan is single-process (slow on full scans); each run loads the whole database (~1 GB RAM typical, unmeasured here).
10. Not done: clamd/clamdscan integration, scan history DB, log rotation, diagnostics export, startup self-check UI, high-contrast/DPI/keyboard tests.
