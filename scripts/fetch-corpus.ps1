<#
  Downloads the "presumed benign" corpus: pinned releases of reputable open-source extensions from their official
  GitHub release pages. Each file lands in its OWN folder under corpus\downloads\<id>\, and is verified against the
  SHA-256 that GitHub publishes for that asset BEFORE anything else touches it. Nothing is executed or extracted here.

  NOTE: a matching hash proves the file is what GitHub hosts, NOT that it is benign. These are presumed benign by
  reputation; see README ("corpus" section).

  Transfer strategy (learned the hard way on a slow link): ONE stream per file, resumable. Many parallel connections to
  GitHub's CDN were observed to connect and then stall at zero bytes. curl aborts a stalled stream (--speed-limit) and
  the loop resumes from the bytes already on disk (-C -).
#>
param([string]$Root = (Join-Path $PSScriptRoot '..\corpus'))
$ErrorActionPreference = 'Stop'
$Root = [IO.Path]::GetFullPath($Root)
$dlRoot = Join-Path $Root 'downloads'
New-Item -ItemType Directory -Force $dlRoot | Out-Null
$h = @{ 'User-Agent' = 'ext-sandbox-corpus'; 'Accept' = 'application/vnd.github+json' }

$entries = @(
  @{ Id = 'ublock-origin-lite';      Repo = 'uBlockOrigin/uBOL-home';        Tag = '2026.1110.1816';   Asset = 'uBOLite_2026.1110.1816.chromium.zip';                    License = 'GPL-3.0' },
  @{ Id = 'dark-reader';             Repo = 'darkreader/darkreader';         Tag = 'v4.9.135';         Asset = 'darkreader-chrome-mv3.zip';                              License = 'MIT' },
  @{ Id = 'stylus';                  Repo = 'openstyles/stylus';             Tag = 'v2.4.17';          Asset = 'stylus-chrome-mv3-v2.4.17-id.zip';                       License = 'GPL-3.0' },
  @{ Id = 'violentmonkey';           Repo = 'violentmonkey/violentmonkey';   Tag = 'v2.50.0';          Asset = 'Violentmonkey-mv3-v2.50.0.zip';                          License = 'MIT' },
  @{ Id = 'refined-github';          Repo = 'refined-github/refined-github'; Tag = '26.11.6';          Asset = 'refined-github-26.11.6-for-local-testing-only.zip';      License = 'MIT' },
  @{ Id = 'sponsorblock';            Repo = 'ajayyy/SponsorBlock';           Tag = '6.1.7';            Asset = 'ChromeExtension.zip';                                    License = 'GPL-3.0' },
  @{ Id = 'return-youtube-dislike';  Repo = 'Anarios/return-youtube-dislike'; Tag = 'v4.1.7';          Asset = 'return-youtube-dislike-chrome-4.1.7.zip';                License = 'GPL-3.0' },
  @{ Id = 'video-speed-controller';  Repo = 'igrigorik/videospeed';          Tag = 'v0.11.1';          Asset = 'videospeed-0.11.1.zip';                                  License = 'MIT' },
  @{ Id = 'web-scrobbler';           Repo = 'web-scrobbler/web-scrobbler';   Tag = 'v3.23.1';          Asset = 'web-scrobbler-chrome.zip';                               License = 'MIT' },
  @{ Id = 'floccus';                 Repo = 'floccusaddon/floccus';          Tag = 'v5.13.0';          Asset = 'floccus-build-v5.13.0-chrome.zip';                       License = 'MPL-2.0' },
  @{ Id = 'bitwarden';               Repo = 'bitwarden/clients';             Tag = 'browser-v2026.10.2'; Asset = 'dist-chrome-2026.10.2.zip';                            License = 'not stated by GitHub' },
  @{ Id = 'consent-o-matic';         Repo = 'cavi-au/Consent-O-Matic';       Tag = 'v1.1.5';           Asset = 'consent-o-matic-v1.1.5-unpacked-release-chromium.zip';   License = 'not stated by GitHub' }
)

function Get-File($url, $size, $dest) {
  # Sequential 2 MB RANGE requests appended to one file. Measured on this network: ranged requests run at ~360 KB/s while
  # a whole-file request to the same URL crawls at ~12 KB/s (GitHub's CDN throttles full transfers here), and many
  # parallel connections stall. One connection at a time, in small ranges, with a retry per chunk, is the fast, reliable path.
  $chunkSize = 2MB
  $part = "$dest.part"
  $tmp = "$dest.chunk"
  if (Test-Path $part) { Remove-Item $part -Force }
  $out = [IO.File]::Create($part)
  try {
    for ($s = [int64]0; $s -lt $size; $s += $chunkSize) {
      $e = [math]::Min($size - 1, $s + $chunkSize - 1)
      $want = $e - $s + 1
      $ok = $false
      # Individual connections stall at random (zero bytes, no error). Drop a connection that is not delivering data
      # within seconds: a fresh one usually succeeds at once (a 300 KB probe takes < 1s on this link).
      for ($try = 1; $try -le 15 -and -not $ok; $try++) {
        if (Test-Path $tmp) { Remove-Item $tmp -Force }
        & curl.exe -sL --connect-timeout 10 --max-time 45 --speed-limit 5000 --speed-time 6 -r "$s-$e" -o $tmp $url
        if ((Test-Path $tmp) -and (Get-Item $tmp).Length -eq $want) { $ok = $true }
      }
      if (-not $ok) { throw "chunk $s-$e failed after 15 tries" }
      $b = [IO.File]::ReadAllBytes($tmp)
      $out.Write($b, 0, $b.Length)
    }
  } finally {
    $out.Close()
    if (Test-Path $tmp) { Remove-Item $tmp -Force }
  }
  if ((Get-Item $part).Length -ne $size) { throw "size mismatch after assembling ($((Get-Item $part).Length) of $size)" }
  Move-Item $part $dest -Force
}

$results = @()
foreach ($e in $entries) {
  $row = [ordered]@{ id = $e.Id; repo = $e.Repo; tag = $e.Tag; asset = $e.Asset; license = $e.License; ok = $false }
  try {
    # release metadata is cached so reruns do not spend GitHub's 60-calls/hour unauthenticated quota
    $cacheFile = Join-Path $Root 'release-cache.json'
    $cache = if (Test-Path $cacheFile) { Get-Content $cacheFile -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
    $key = "$($e.Repo)@$($e.Tag)"
    if ($cache.PSObject.Properties.Name -contains $key) {
      $rel = $cache.$key
    } else {
      $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$($e.Repo)/releases/tags/$($e.Tag)" -Headers $h -TimeoutSec 30
      $slim = [pscustomobject]@{ published_at = $rel.published_at; assets = @($rel.assets | ForEach-Object { [pscustomobject]@{ name = $_.name; size = $_.size; digest = $_.digest; browser_download_url = $_.browser_download_url } }) }
      $cache | Add-Member -NotePropertyName $key -NotePropertyValue $slim -Force
      $cache | ConvertTo-Json -Depth 6 | Out-File $cacheFile -Encoding utf8
      $rel = $slim
    }
    $a = $rel.assets | Where-Object { $_.name -eq $e.Asset } | Select-Object -First 1
    if (-not $a) { throw "asset not found in release $($e.Tag)" }
    if (-not $a.digest) { throw 'GitHub publishes no digest for this asset: refusing to accept an unverifiable file' }
    $want = ($a.digest -replace '^sha256:', '').ToLower()
    $dir = Join-Path $dlRoot $e.Id
    $dest = Join-Path $dir $e.Asset
    $sw = [Diagnostics.Stopwatch]::StartNew()
    # a file that is already here AND matches GitHub's hash is kept as is (never re-downloaded, never wiped)
    $have = (Test-Path $dest) -and ((Get-FileHash $dest -Algorithm SHA256).Hash.ToLower() -eq $want)
    if (-not $have) {
      if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
      New-Item -ItemType Directory $dir | Out-Null
      Get-File $a.browser_download_url ([int64]$a.size) $dest
    }
    $got = (Get-FileHash $dest -Algorithm SHA256).Hash.ToLower()
    $magic = [IO.File]::ReadAllBytes($dest)[0..1] -join ','
    if ($got -ne $want) { Remove-Item $dest -Force; throw "SHA-256 MISMATCH (expected $want, got $got): file deleted" }
    if ($magic -ne '80,75') { Remove-Item $dest -Force; throw "not a zip archive (magic $magic): file deleted" }
    $row.ok = $true; $row.sizeBytes = [int64]$a.size; $row.sha256 = $got; $row.sha256VerifiedAgainstGitHub = $true
    $row.url = $a.browser_download_url; $row.publishedAt = $rel.published_at; $row.downloadedAt = (Get-Date).ToString('s')
    "{0,-24} OK    {1,6:N2} MB  {2,5:N1}s  sha256 verified{3}" -f $e.Id, ($a.size / 1MB), $sw.Elapsed.TotalSeconds, $(if ($have) { '  (already present, kept)' } else { '' })
  } catch {
    $row.error = $_.Exception.Message.Split("`n")[0]
    "{0,-24} FAILED  {1}" -f $e.Id, $row.error
  }
  $results += [pscustomobject]$row
}
# Results go to their own file. benign-manifest.json is the curated record (scan results, coverage notes) and is written
# by scripts\add-to-corpus.ps1, so this script must never overwrite it.
$out = Join-Path $Root 'fetch-results.json'
[pscustomobject]@{ generatedAt = (Get-Date).ToString('s'); entries = $results } | ConvertTo-Json -Depth 5 | Out-File $out -Encoding utf8
"--- $(@($results | Where-Object ok).Count)/$($results.Count) downloaded and verified; results: $out"
