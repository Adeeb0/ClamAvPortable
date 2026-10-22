# Building
**Core + tests (any OS, offline-capable):** `cd tests/ClamAvPortable.Tests && dotnet run -c Release`
Integration tests: set `CLAMAV_ENGINE_DIR` (extracted official ZIP). On Linux also `CLAMAV_LAUNCHER=/usr/lib/wine/wine64`, `WINEPREFIX`, `LANG=C.UTF-8`. PGP tests need `PGP_FIXTURE_DIR`, `CLAMAV_SIG_FILE`.
**Portable release (Windows 10/11 x64, .NET 8 SDK, internet):** `pwsh build/Publish-Portable.ps1`
Note: `nuget.config` at repo root points to an empty local feed for the offline sandbox — delete it on a normal machine.
