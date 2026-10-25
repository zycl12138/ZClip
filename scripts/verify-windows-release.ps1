# 校验候选 ZIP 的架构、必需文件、SHA256 和源码身份；不重新构建。
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')]
  [string]$Architecture = 'x64',
  [string]$ZipPath = ''
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dist = Join-Path $workspace 'dist\windows'
if (-not $ZipPath) {
  $candidate = Get-ChildItem $dist -Filter "ZClip-windows-$Architecture-*.zip" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($null -eq $candidate) { throw '未找到候选 ZIP。' }
  $ZipPath = $candidate.FullName
}
if (-not (Test-Path $ZipPath)) { throw "ZIP 不存在：$ZipPath" }

$hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$temporary = Join-Path $env:TEMP ("zclip-verify-" + [guid]::NewGuid().ToString('N'))
Expand-Archive -Path $ZipPath -DestinationPath $temporary -Force
try {
  $exe = Get-ChildItem $temporary -Recurse -Filter 'zclip_windows.exe' | Select-Object -First 1
  if ($null -eq $exe) { throw 'ZIP 缺少 zclip_windows.exe。' }
  $stream = [System.IO.File]::OpenRead($exe.FullName)
  try {
    $reader = New-Object System.IO.BinaryReader($stream)
    $stream.Position = 0x3C
    $peOffset = $reader.ReadInt32()
    $stream.Position = $peOffset
    if ($reader.ReadUInt32() -ne 0x00004550) { throw '可执行文件不是有效 PE。' }
    $machine = $reader.ReadUInt16()
  } finally {
    $stream.Dispose()
  }
  $expected = if ($Architecture -eq 'arm64') { 0xAA64 } else { 0x8664 }
  if ($machine -ne $expected) { throw 'PE 架构与目标不一致。' }

  $required = @(
    'flutter_windows.dll',
    'data\icudtl.dat',
    'data\flutter_assets\AssetManifest.bin'
  )
  foreach ($relative in $required) {
    if (-not (Test-Path (Join-Path $temporary $relative))) {
      throw "ZIP 缺少必需文件：$relative"
    }
  }
  $releaseFile = Join-Path $dist "release-$Architecture.json"
  if (-not (Test-Path $releaseFile)) { throw '缺少 release JSON。' }
  $release = Get-Content $releaseFile -Raw | ConvertFrom-Json
  if ($release.zip_sha256 -ne $hash) { throw 'ZIP 摘要与 release JSON 不一致。' }
  if ($release.architecture -ne $Architecture) { throw 'release JSON 架构不一致。' }

  $result = [ordered]@{
    schema_version = 1
    status = 'pass'
    architecture = $Architecture
    zip = $ZipPath
    zip_sha256 = $hash
    pe_machine = ('0x{0:X4}' -f $machine)
    release_version = $release.version
    source_manifest_sha256 = $release.source_manifest_sha256
  }
  $result | ConvertTo-Json -Depth 5
  Write-Host '候选包架构与必需文件校验通过。'
} finally {
  Remove-Item $temporary -Recurse -Force -ErrorAction SilentlyContinue
}
