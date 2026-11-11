<#
  Files ONE user-downloaded release archive into the corpus, after verifying it:
    1. SHA-256 and size must equal what GitHub publishes for that exact release asset (looked up by repo + tag + name;
       release metadata is cached in corpus\release-cache.json so reruns do not spend the 60/hour API quota)
    2. the archive is inspected WITHOUT extracting: a single manifest.json, MV3, name/version/permissions printed
    3. only then is it copied into corpus\downloads\<Id>\ and recorded in corpus\benign-manifest.json
  A mismatch stops everything; nothing is copied. A matching hash proves integrity, not that the code is benign.
#>
param(
  [Parameter(Mandatory)][string]$Id,
  [Parameter(Mandatory)][string]$Repo,     # e.g. openstyles/stylus
  [Parameter(Mandatory)][string]$Tag,      # e.g. v2.4.17
  [Parameter(Mandatory)][string]$Asset,    # e.g. stylus-chrome-mv3-v2.4.17-id.zip
  [Parameter(Mandatory)][string]$Source,   # the file the user downloaded
  [string]$License = 'unknown',
  [string]$Root = ''
)
$ErrorActionPreference = 'Stop'
# (not a parameter default: $PSScriptRoot is empty there on Windows PowerShell 5.1)
if (-not $Root) { $Root = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..\corpus' }
$Root = [IO.Path]::GetFullPath($Root)
New-Item -ItemType Directory -Force $Root | Out-Null
if (-not (Test-Path $Source)) { throw "source file not found: $Source" }
$fi = Get-Item $Source
if ($fi.Name -ne $Asset) { Write-Warning "file name '$($fi.Name)' differs from the expected asset name '$Asset'" }
$got = (Get-FileHash $Source -Algorithm SHA256).Hash.ToLower()

# --- 1. what does GitHub say this asset's hash is? (cached) ---
$cacheFile = Join-Path $Root 'release-cache.json'
$cache = if (Test-Path $cacheFile) { Get-Content $cacheFile -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
$key = "$Repo@$Tag"
if ($cache.PSObject.Properties.Name -contains $key) { $rel = $cache.$key }
else {
  $h = @{ 'User-Agent' = 'ext-sandbox-corpus'; 'Accept' = 'application/vnd.github+json' }
  $r = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" -Headers $h -TimeoutSec 30
  $rel = [pscustomobject]@{ published_at = $r.published_at; assets = @($r.assets | ForEach-Object { [pscustomobject]@{ name = $_.name; size = $_.size; digest = $_.digest; browser_download_url = $_.browser_download_url } }) }
  $cache | Add-Member -NotePropertyName $key -NotePropertyValue $rel -Force
  $cache | ConvertTo-Json -Depth 6 | Out-File $cacheFile -Encoding utf8
}
$a = $rel.assets | Where-Object { $_.name -eq $Asset } | Select-Object -First 1
if (-not $a) { throw "asset '$Asset' not found in release $Repo $Tag" }
if (-not $a.digest) { throw 'GitHub publishes no digest for this asset: cannot verify, refusing' }
$want = ($a.digest -replace '^sha256:', '').ToLower()
"asset       : $Repo $Tag / $Asset"
"sha256 yours : $got"
"sha256 GitHub: $want"
$hashOk = ($got -eq $want); $sizeOk = ($fi.Length -eq [int64]$a.size)
"HASH MATCH: $hashOk    SIZE MATCH: $sizeOk ($($fi.Length) vs $($a.size))"
if (-not ($hashOk -and $sizeOk)) { throw "VERIFICATION FAILED: this is not the file GitHub publishes. Nothing was copied." }

# --- 2. inspect without extracting ---
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [IO.Compression.ZipFile]::OpenRead($Source)
try {
  $manifests = @($z.Entries | Where-Object { $_.Name -eq 'manifest.json' })
  "entries: $($z.Entries.Count)   unpacked: {0:N2} MB   manifest.json files: $($manifests.Count) ($(($manifests | ForEach-Object { $_.FullName }) -join ', '))" -f (($z.Entries | Measure-Object Length -Sum).Sum / 1MB)
  if ($manifests.Count -ne 1) { throw "expected exactly one manifest.json, found $($manifests.Count)" }
  $sr = New-Object IO.StreamReader($manifests[0].Open()); $mj = ($sr.ReadToEnd() -replace '^﻿', '') | ConvertFrom-Json; $sr.Close()
  "manifest    : name=$($mj.name)  version=$($mj.version)  MV$($mj.manifest_version)"
  "permissions : $($mj.permissions -join ', ')"
  "hosts       : $(@($mj.host_permissions) -join ', ')"
  if ([int]$mj.manifest_version -ne 3) { Write-Warning 'NOT Manifest V3: Chromium 158 will refuse to load it' }
  $risky = $z.Entries | Where-Object { $_.Name -match '\.(exe|dll|msi|bat|cmd|ps1|scr|vbs|jar|apk)$' }
  "executables inside: $(@($risky).Count)"
} finally { $z.Dispose() }

# --- 3. file it and record it ---
$dir = Join-Path $Root "downloads\$Id"
New-Item -ItemType Directory -Force $dir | Out-Null
$dest = Join-Path $dir $Asset
$same = (Test-Path $dest) -and ((Resolve-Path $Source).Path -eq (Resolve-Path $dest).Path)
if (-not $same) { Copy-Item $Source $dest -Force }   # (a file the downloader already put in place is not copied onto itself)
$mf = Join-Path $Root 'benign-manifest.json'
$j = Get-Content $mf -Raw | ConvertFrom-Json
$entry = [pscustomobject]@{
  id = $Id; name = $mj.name; version = $mj.version; manifestVersion = [int]$mj.manifest_version
  repo = "https://github.com/$Repo"; license = $License
  source = "official GitHub release $Tag, asset $Asset, downloaded by the user"
  archiveSha256 = $got; archiveBytes = $fi.Length
  verification = 'SHA-256 and size match the digest GitHub publishes for this release asset'
  status = 'downloaded, scan pending'
}
$j.entries = @(@($j.entries) | Where-Object { $_.id -ne $Id }) + $entry
$j.pending = @(@($j.pending) | Where-Object { $_ -notmatch "^$([regex]::Escape($Id))( |$)" })
$j | ConvertTo-Json -Depth 6 | Out-File $mf -Encoding utf8
"FILED: $dest"
