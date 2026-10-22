# Research (verified vs. unverified)

## Verified in the authoring sandbox
| Fact | How verified |
|---|---|
| Latest ClamAV release is **1.5.4** (not just "1.5.x assumed") | `github.com/Cisco-Talos/clamav/releases/latest` redirect → tag `clamav-1.5.4`; release lists `clamav-1.5.4.win.x64.zip` + `.sig` |
| 1.5.4 fixes CVEs that affect ≤ 1.5.3 (GPT partition parser, PESpin unpacker, others) | Third-party release-notes mirror (newreleases.io) — **secondary source**, check upstream notes |
| Windows package contents: `clamscan, freshclam, clamd, clamdscan, clamconf, sigtool, clamdtop, clamsubmit, clambc`, VC++ runtime DLLs, `certs/clamav.crt`, `conf_examples/*.sample`, `COPYING/*` | Listed the downloaded ZIP (214 files, ~940 MB extracted) |
| Real CLI surface | Ran `clamscan.exe --help`, `freshclam.exe --help` (Wine). Saved in `docs/evidence/` |
| **clamscan has no progress option** | Not present in 1.5.4 `--help` |
| Exit codes: 0 clean, 1 infected, 2 error | Observed with real runs (clean/EICAR/missing file/empty DB/bad flag) |
| Custom-signature hits print `Name.UNOFFICIAL FOUND` | Observed |
| `--move` fails under Wine: `Failed copying alternate data streams … Error: 50` | Observed (see KNOWN_LIMITATIONS) |
| freshclam offline: exit 11 + network errors | Observed |
| Arabic-named folders/files scan correctly | Observed under Wine with a UTF-8 locale (not native Windows) |

## Not verified
* `docs.clamav.net`, `www.clamav.net` were unreachable from the sandbox shell; documentation was not read directly (only a search snippet of the download page, which was stale: showed 1.5.2).
* Official PGP signing key / fingerprint not obtained ⇒ package signature **not verified**.
* `reicon.dev` not reachable ⇒ no icons taken from it; OS icon font used instead.
* Anything requiring real Windows 10 (WPF rendering, RTL layout, DPI, Unicode console code page behaviour).
