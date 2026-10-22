# Run on Windows with the .NET 8 SDK + internet. NOT executed in the authoring sandbox.
$ErrorActionPreference = 'Stop'
$ver   = '1.5.4'
$root  = Split-Path $PSScriptRoot -Parent
$stage = Join-Path $root 'dist\ClamAV-Portable'
$zip   = Join-Path $root "dist\clamav-$ver.win.x64.zip"
Remove-Item (Join-Path $root 'dist') -Recurse -Force -ErrorAction SilentlyContinue
New-Item $stage -ItemType Directory | Out-Null
Remove-Item (Join-Path $root 'nuget.config') -ErrorAction SilentlyContinue   # sandbox-only offline feed
dotnet publish "$root\src\ClamAvPortable.App" -c Release -r win-x64 --self-contained true -o $stage
$base = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$ver"
Invoke-WebRequest "$base/clamav-$ver.win.x64.zip" -OutFile $zip
Invoke-WebRequest "$base/clamav-$ver.win.x64.zip.sig" -OutFile "$zip.sig"
$h = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
"engine zip sha256: $h"
if ($h -ne '0d9e0228b2674137ea1a2853566c98a0278ad52ab2582c3d6dbd75373848c395') { throw 'Engine ZIP hash differs from the one recorded during research; verify the .sig with gpg before continuing.' }
Expand-Archive $zip "$root\dist\_x"
Move-Item "$root\dist\_x\clamav-$ver.win.x64" "$stage\engine"
foreach ($d in 'config','data\database','data\quarantine','data\logs','data\reports','data\tmp','data\updates') { New-Item "$stage\$d" -ItemType Directory -Force | Out-Null }
Copy-Item "$root\README.md","$root\CHANGELOG.md" $stage
Copy-Item "$root\docs" "$stage\docs" -Recurse
@{ gui='0.1.0'; engine=$ver; arch='win-x64'; engineZipSha256=$h; built=(Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json | Set-Content "$stage\manifest.json"
$out = Join-Path $root 'dist\ClamAV-Portable-Windows-x64.zip'
Compress-Archive $stage $out
"archive sha256: " + (Get-FileHash $out -Algorithm SHA256).Hash
