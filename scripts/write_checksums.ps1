# Write SHA-256 checksums for release files into dist\SHA256SUMS.txt (free, no tools needed).
$ErrorActionPreference = 'Stop'
$dist = Join-Path (Split-Path $PSScriptRoot -Parent) 'dist'
if (-not (Test-Path $dist)) { throw "No dist folder found. Build with build_exe.bat first." }
$files = Get-ChildItem -LiteralPath $dist -File |
    Where-Object { $_.Name -match '\.(exe|zip|msi)$' } |
    Sort-Object Name
if (-not $files) { throw "No release files found in $dist." }
$lines = foreach ($f in $files) {
    $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower()
    "$hash  $($f.Name)"
}
$out = Join-Path $dist 'SHA256SUMS.txt'
$lines | Set-Content -LiteralPath $out -Encoding ascii
Write-Output "Wrote $out"
Get-Content -LiteralPath $out
