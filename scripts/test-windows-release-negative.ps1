# 验证发布校验器会拒绝改源码、替换清单、缺 AOT、缺运行库、错误版本和 Debug 冒充。
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')]
  [string]$Architecture = 'x64',
  [string]$ZipPath = ''
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dist = Join-Path $workspace 'dist\windows'
$verifier = Join-Path $PSScriptRoot 'verify-windows-release.ps1'
$releaseFile = Join-Path $dist "release-$Architecture.json"
if (-not (Test-Path $releaseFile)) { throw '缺少 release JSON，无法执行负面用例。' }
$originalRelease = Get-Content $releaseFile -Raw
$release = $originalRelease | ConvertFrom-Json
if (-not $ZipPath) { $ZipPath = Join-Path $dist $release.zip_name }
if (-not (Test-Path $ZipPath)) { throw "ZIP 不存在：$ZipPath" }

$temporary = Join-Path $env:TEMP ("zclip-negative-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
$results = New-Object System.Collections.Generic.List[object]

function Test-Rejected([string]$Name, [string]$CandidateZip, [string]$SourcePath = '') {
  $before = $originalRelease
  try {
    if ($CandidateZip) {
      $copy = $before | ConvertFrom-Json
      $copy.zip_name = Split-Path $CandidateZip -Leaf
      $copy.zip_sha256 = (Get-FileHash $CandidateZip -Algorithm SHA256).Hash.ToLowerInvariant()
      $copy | ConvertTo-Json -Depth 5 | Set-Content $releaseFile -Encoding UTF8
    }
    $sourceBefore = $null
    if ($SourcePath) {
      $sourceBefore = [System.IO.File]::ReadAllBytes($SourcePath)
      [System.IO.File]::AppendAllText($SourcePath, "`nnegative source mutation`n")
    }
    $rejected = $false
    $message = ''
    try {
      $target = if ($CandidateZip) { $CandidateZip } else { $ZipPath }
      & $verifier -Architecture $Architecture -ZipPath $target | Out-Null
    } catch {
      $rejected = $true
      $message = $_.Exception.Message
    } finally {
      if ($SourcePath -and $null -ne $sourceBefore) {
        [System.IO.File]::WriteAllBytes($SourcePath, $sourceBefore)
      }
    }
    if (-not $rejected) {
      throw "负面用例未被拒绝：$Name"
    }
    $results.Add([ordered]@{
      id = $Name
      expected = 'reject'
      observed = 'reject'
      status = 'pass'
      reason = $message
    })
  } finally {
    Set-Content -Path $releaseFile -Value $before -Encoding UTF8
  }
}

function Read-Candidate([string]$Zip) {
  $target = Join-Path $temporary ([guid]::NewGuid().ToString('N'))
  Expand-Archive -Path $Zip -DestinationPath $target -Force
  return $target
}

function Write-Candidate([string]$Root, [string]$Name) {
  $directory = Join-Path $temporary "zip-$Name"
  New-Item -ItemType Directory -Path $directory -Force | Out-Null
  $path = Join-Path $directory $release.zip_name
  Compress-Archive -Path (Join-Path $Root '*') -DestinationPath $path -Force
  return $path
}

try {
  Test-Rejected 'source-changed' $null (Join-Path $workspace 'pubspec.yaml')

  $root = Read-Candidate $ZipPath
  $manifest = Join-Path $root 'source-manifest.json'
  $text = Get-Content $manifest -Raw
  Set-Content -Path $manifest -Value ($text + "`n") -Encoding UTF8
  Test-Rejected 'manifest-replaced' (Write-Candidate $root 'manifest-replaced')

  $root = Read-Candidate $ZipPath
  Remove-Item (Join-Path $root 'data\app.so') -Force
  Test-Rejected 'missing-aot' (Write-Candidate $root 'missing-aot')

  $root = Read-Candidate $ZipPath
  Get-ChildItem (Join-Path $root 'msvcp*.dll') | Remove-Item -Force
  Test-Rejected 'missing-crt' (Write-Candidate $root 'missing-crt')

  $root = Read-Candidate $ZipPath
  Remove-Item (Join-Path $root 'data\app.so') -Force
  New-Item -ItemType File -Path (Join-Path $root 'data\flutter_assets\kernel_blob.bin') `
    -Force | Out-Null
  Test-Rejected 'debug-as-release' (Write-Candidate $root 'debug-as-release')

  try {
    $wrong = Get-Content $releaseFile -Raw | ConvertFrom-Json
    $wrong.version = '9.9.9+9999'
    $wrong.pe_file_version = '9.9.9+9999'
    $wrong | ConvertTo-Json -Depth 5 | Set-Content $releaseFile -Encoding UTF8
    $rejected = $false
    $message = ''
    try {
      & $verifier -Architecture $Architecture -ZipPath $ZipPath | Out-Null
    } catch {
      $rejected = $true
      $message = $_.Exception.Message
    }
    if (-not $rejected) { throw '负面用例未被拒绝：wrong-version' }
    $results.Add([ordered]@{
      id = 'wrong-version'
      expected = 'reject'
      observed = 'reject'
      status = 'pass'
      reason = $message
    })
  } finally {
    Set-Content -Path $releaseFile -Value $originalRelease -Encoding UTF8
  }

  $summary = [ordered]@{
    schema_version = 1
    architecture = $Architecture
    zip = $ZipPath
    cases = $results
    status = if (@($results | Where-Object { $_.status -ne 'pass' }).Count -eq 0) {
      'pass'
    } else {
      'fail'
    }
  }
  $summary | ConvertTo-Json -Depth 6
  if ($summary.status -ne 'pass') { exit 1 }
} finally {
  Set-Content -Path $releaseFile -Value $originalRelease -Encoding UTF8
  Remove-Item $temporary -Recurse -Force -ErrorAction SilentlyContinue
}
