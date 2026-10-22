# Portability
Layout (engine kept in upstream layout so its DLLs/certs resolve): `ClamAV-Portable.exe`, .NET runtime files, `engine/` (official package contents), `config/`, `data/{database,quarantine,logs,reports,tmp,updates}`.
* Paths derive from `AppContext.BaseDirectory`; every engine call passes `--database/--cvdcertsdir/--tempdir/--datadir` explicitly; working dir = engine dir.
* No registry, AppData or ProgramData writes. Manifest `asInvoker`.
* Startup probes each data dir for writability (read-only media is reported).
* Scanning needs no network once a database exists.
* **Quarantine on FAT32/exFAT** is why quarantine is GUI-side (engine `--move` copies NTFS alternate data streams).
* Free-disk-space check for updates and "other scan running" check are **not implemented yet** (gate covers only this process).
