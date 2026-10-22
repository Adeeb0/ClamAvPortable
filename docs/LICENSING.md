# Licensing (not legal advice)
* ClamAV is **GPL-2.0**; the package bundles third-party components (see `engine/COPYING/*`: bzip2, curl, LGPL, zlib, PCRE, YARA, unrar, …). Ship `COPYING.txt` + `COPYING/` unmodified and point to the matching source (`clamav-1.5.4.tar.gz`).
* The GUI launches ClamAV as a separate process; choose the GUI licence deliberately (GPL-2.0-compatible is the safe choice). **Not decided here.**
* VC++ runtime DLLs ship inside the official ZIP.
* **ClamAV logo/trademark**: not bundled — redistribution terms unverified. The UI uses a text wordmark and a teal palette; add the official logo only after confirming terms.
* **Icons**: `reicon.dev` unreachable, licence unverified ⇒ not used. UI uses the OS font *Segoe MDL2 Assets* (not redistributed).
* .NET runtime (MIT) is bundled by self-contained publish.
