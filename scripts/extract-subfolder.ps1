<#
  Extracts ONE sub-folder of an archive into a fresh directory, treating the archive as untrusted:
  zip-slip guard (never writes outside the target), caps on entry count / per-file / total size, no execution.
  Used for repository snapshots that contain several builds (e.g. chromium/ and firefox/) where the sandbox's ingest
  step correctly refuses to guess which one to run.
#>
param(
  [Parameter(Mandatory)][string]$Zip,
  [Parameter(Mandatory)][string]$Prefix,     # e.g. 'uBOL-home-main/chromium/'
  [Parameter(Mandatory)][string]$Out,
  [int]$MaxFiles = 5000, [long]$MaxFileBytes = 100MB, [long]$MaxTotalBytes = 300MB
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$Out = [IO.Path]::GetFullPath($Out)
if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
New-Item -ItemType Directory -Force $Out | Out-Null
$z = [IO.Compression.ZipFile]::OpenRead($Zip)
try {
  $entries = @($z.Entries | Where-Object { $_.FullName.StartsWith($Prefix) -and $_.Name })
  if ($entries.Count -eq 0) { throw "no files under '$Prefix'" }
  if ($entries.Count -gt $MaxFiles) { throw "too many entries ($($entries.Count) > $MaxFiles)" }
  $total = ($entries | Measure-Object Length -Sum).Sum
  if ($total -gt $MaxTotalBytes) { throw "unpacked size too large ($total > $MaxTotalBytes)" }
  $n = 0
  foreach ($e in $entries) {
    if ($e.Length -gt $MaxFileBytes) { throw "entry too large: $($e.FullName)" }
    $rel = $e.FullName.Substring($Prefix.Length)
    $target = [IO.Path]::GetFullPath((Join-Path $Out $rel))
    if (-not $target.StartsWith($Out + [IO.Path]::DirectorySeparatorChar)) { throw "unsafe path in archive: $($e.FullName)" }
    New-Item -ItemType Directory -Force (Split-Path $target) | Out-Null
    [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $target, $true)
    $n++
  }
  "extracted $n files ({0:N1} MB) to $Out" -f ($total / 1MB)
} finally { $z.Dispose() }
