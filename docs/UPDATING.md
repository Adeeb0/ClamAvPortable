# Updating — three separate mechanisms
1. **Virus database** — Settings → Update now (`freshclam.exe`). Success requires exit 0, no ERROR lines and valid main+daily CVD files on disk.
2. **Engine** — Settings → Check. Install is manual until the ClamAV PGP key fingerprint is pinned from an official source; then download `clamav-<v>.win.x64.zip` + `.sig`, verify, replace `engine/` while the app is closed.
3. **GUI** — no official feed. Set `GuiReleaseFeedUrl` only when you operate one.
