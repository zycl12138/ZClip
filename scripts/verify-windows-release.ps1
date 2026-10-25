# 校验候选 ZIP 的版本、架构、运行库、AOT、许可证、源码身份与 PE 版本；不重新构建。
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')]
  [string]$Architecture = 'x64',
  [string]$ZipPath = ''
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dist = Join-Path $workspace 'dist\windows'
$releaseFile = Join-Path $dist "release-$Architecture.json"
if (-not (Test-Path $releaseFile)) { throw '缺少 release JSON。' }
$release = Get-Content $releaseFile -Raw | ConvertFrom-Json
if ($release.architecture -ne $Architecture) {
  throw 'release JSON 架构与目标不一致。'
}
if ($release.mode -notin @('release', 'profile', 'debug')) {
  throw 'release JSON 构建模式无效。'
}
if (-not $ZipPath) {
  if (-not $release.zip_name) { throw 'release JSON 缺少 zip_name。' }
  $ZipPath = Join-Path $dist $release.zip_name
}
if (-not (Test-Path $ZipPath)) { throw "ZIP 不存在：$ZipPath" }
if ((Split-Path $ZipPath -Leaf) -ne $release.zip_name) {
  throw 'ZIP 文件名与 release JSON 不一致。'
}
if ($release.version -notmatch '^([0-9]+)\.([0-9]+)\.([0-9]+)\+([0-9]+)$') {
  throw 'release JSON 版本格式无效。'
}
if ($release.zip_sha256 -notmatch '^[0-9a-f]{64}$') {
  throw 'release JSON ZIP 摘要无效。'
}
$hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($hash -ne $release.zip_sha256) { throw 'ZIP 摘要与 release JSON 不一致。' }
$expectedZipName = "ZClip-windows-$Architecture-$($release.version).zip"
if ($release.zip_name -ne $expectedZipName) {
  throw 'ZIP 名称未绑定版本、架构或构建模式。'
}

$temporary = Join-Path $env:TEMP ("zclip-verify-" + [guid]::NewGuid().ToString('N'))
Expand-Archive -Path $ZipPath -DestinationPath $temporary -Force
try {
  function Get-PeMachine([string]$Path) {
    $stream = [System.IO.File]::OpenRead($Path)
    try {
      $reader = New-Object System.IO.BinaryReader($stream)
      $stream.Position = 0x3C
      $peOffset = $reader.ReadInt32()
      $stream.Position = $peOffset
      if ($reader.ReadUInt32() -ne 0x00004550) { throw "不是有效 PE：$Path" }
      return $reader.ReadUInt16()
    } finally {
      $stream.Dispose()
    }
  }

  $exe = Join-Path $temporary 'zclip_windows.exe'
  if (-not (Test-Path $exe)) { throw 'ZIP 根目录缺少 zclip_windows.exe。' }
  $expectedMachine = if ($Architecture -eq 'arm64') { 0xAA64 } else { 0x8664 }
  if ($release.pe_machine -ne ('0x{0:X4}' -f $expectedMachine)) {
    throw 'release JSON PE 架构与目标不一致。'
  }
  if ((Get-PeMachine $exe) -ne $expectedMachine) {
    throw '可执行文件 PE 架构与目标不一致。'
  }
  $flutterDll = Join-Path $temporary 'flutter_windows.dll'
  if (-not (Test-Path $flutterDll)) { throw 'ZIP 缺少 flutter_windows.dll。' }
  foreach ($dll in Get-ChildItem $temporary -Filter '*.dll') {
    if ((Get-PeMachine $dll.FullName) -ne $expectedMachine) {
      throw "ZIP 中混入错误架构的 DLL：$($dll.Name)"
    }
  }

  $versionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
  if ($versionInfo.FileVersion.Trim() -ne $release.version) {
    throw ("PE 文件版本与 release JSON 不一致：{0} != {1}。" -f
      $versionInfo.FileVersion, $release.version)
  }
  if ($release.pe_file_version -ne $release.version) {
    throw 'release JSON PE 版本记录不一致。'
  }

  $required = @(
    'data\icudtl.dat',
    'data\flutter_assets\AssetManifest.bin',
    'licenses\mdns-LICENSE.txt',
    'licenses\THIRD_PARTY.md',
    'licenses\openssl-copyright.txt',
    'licenses\sqlite3-copyright.txt',
    'licenses\nlohmann-json-copyright.txt',
    'source-manifest.json'
  )
  if ($release.mode -eq 'debug') {
    $required += 'data\flutter_assets\kernel_blob.bin'
  } else {
    $required += 'data\app.so'
  }
  foreach ($relative in $required) {
    if (-not (Test-Path (Join-Path $temporary $relative))) {
      throw "ZIP 缺少必需文件：$relative"
    }
  }
  $msvcpRuntime = @(Get-ChildItem $temporary -Filter 'msvcp*.dll')
  $vcruntimeRuntime = @(Get-ChildItem $temporary -Filter 'vcruntime*.dll')
  if ($msvcpRuntime.Count -eq 0 -or $vcruntimeRuntime.Count -eq 0) {
    throw 'ZIP 缺少匹配的 MSVC 运行库（msvcp*/vcruntime*）。'
  }
  if ($release.mode -ne 'debug' -and
      (Test-Path (Join-Path $temporary 'data\flutter_assets\kernel_blob.bin'))) {
    throw '候选包标记为非 Debug，却包含 JIT kernel。'
  }
  if ($release.mode -eq 'debug' -and
      (Test-Path (Join-Path $temporary 'data\app.so'))) {
    throw 'Debug 候选包混入 AOT 快照。'
  }

  $packagedManifest = Join-Path $temporary 'source-manifest.json'
  $manifestHash = (Get-FileHash $packagedManifest -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($manifestHash -ne $release.source_manifest_sha256) {
    throw '源码清单摘要与 release JSON 不一致。'
  }
  $manifest = Get-Content $packagedManifest -Raw | ConvertFrom-Json
  if ($manifest.schema_version -ne 2 -or -not $manifest.files) {
    throw '源码清单结构无效。'
  }
  if ($manifest.commit -ne $release.commit -or
      $manifest.version -ne $release.version -or
      $manifest.architecture -ne $Architecture -or
      $manifest.mode -ne $release.mode) {
    throw '源码清单身份与 release JSON 不一致。'
  }
  if ($manifest.aggregate_sha256 -ne $release.source_manifest_aggregate) {
    throw '源码清单聚合摘要与 release JSON 不一致。'
  }
  if (-not $release.commit -or $release.commit -notmatch '^[0-9a-f]{40}$') {
    throw 'release JSON 缺少有效提交。'
  }
  $builder = New-Object System.Text.StringBuilder
  $seen = New-Object 'System.Collections.Generic.HashSet[string]'
  $previous = ''
  foreach ($entry in $manifest.files) {
    if (-not $entry.path -or $entry.sha256 -notmatch '^[0-9a-f]{64}$') {
      throw '源码清单包含无效条目。'
    }
    if (-not $seen.Add($entry.path)) {
      throw "源码清单包含重复路径：$($entry.path)"
    }
    if ($previous -and [string]::CompareOrdinal($previous, $entry.path) -ge 0) {
      throw '源码清单路径未按稳定顺序排列。'
    }
    $previous = $entry.path
    [void]$builder.Append("$($entry.sha256)  $($entry.path)`n")
  }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($builder.ToString())
    $computed = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
  } finally {
    $sha.Dispose()
  }
  if ($computed -ne $manifest.aggregate_sha256) {
    throw '源码清单聚合摘要重算不一致。'
  }
  if ($manifest.file_count -ne $manifest.files.Count) {
    throw '源码清单文件计数不一致。'
  }

  # 重新生成清单，验证 ZIP 内清单确实对应当前源码树；改源码或替换清单都会失败。
  $regenerated = Join-Path $env:TEMP ("zclip-manifest-" + [guid]::NewGuid().ToString('N') + '.json')
  try {
    python (Join-Path $workspace 'scripts\source-manifest.py') `
      --output $regenerated --commit $release.commit --version $release.version `
      --architecture $Architecture --mode $release.mode
    if ($LASTEXITCODE -ne 0) { throw '源码清单重算失败。' }
    $regeneratedHash = (Get-FileHash $regenerated -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($regeneratedHash -ne $manifestHash) {
      throw '当前源码树与包内源码清单不一致。'
    }
  } finally {
    Remove-Item $regenerated -Force -ErrorAction SilentlyContinue
  }

  $result = [ordered]@{
    schema_version = 2
    status = 'pass'
    architecture = $Architecture
    mode = $release.mode
    version = $release.version
    commit = $release.commit
    zip = $ZipPath
    zip_sha256 = $hash
    pe_machine = ('0x{0:X4}' -f $expectedMachine)
    pe_file_version = $versionInfo.FileVersion.Trim()
    source_manifest_sha256 = $manifestHash
    source_manifest_aggregate = $manifest.aggregate_sha256
    source_tree_verified = $true
  }
  $result | ConvertTo-Json -Depth 5
  Write-Host '候选包版本、架构、运行库、AOT、许可证、源码身份与 PE 版本校验通过。'
} finally {
  Remove-Item $temporary -Recurse -Force -ErrorAction SilentlyContinue
}
