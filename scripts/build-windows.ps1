# 构建单架构 Windows 候选 ZIP；固定输出路径、写入 PE 版本与可复核源码身份。
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')]
  [string]$Architecture = 'x64',
  [ValidateSet('debug', 'profile', 'release')]
  [string]$Mode = 'release',
  [int]$BuildNumber = 0,
  [switch]$SkipChecks,
  [switch]$AllowDirty
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$hostArch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'x64' }
  'ARM64' { 'arm64' }
  default { throw "不支持的宿主架构：$env:PROCESSOR_ARCHITECTURE" }
}
if ($hostArch -ne $Architecture) {
  throw "构建宿主架构 $hostArch 与目标 $Architecture 不一致；请在对应 Windows 环境构建。"
}
$envFile = Join-Path $workspace '.tools\windows-env.ps1'
if (Test-Path $envFile) { . $envFile }
if (-not $env:VCPKG_INSTALLED_DIR) {
  throw '缺少 VCPKG_INSTALLED_DIR；请先运行 bootstrap-windows.ps1。'
}
$triplet = "$Architecture-windows-static-md"
if ($env:VCPKG_TARGET_TRIPLET -and $env:VCPKG_TARGET_TRIPLET -ne $triplet) {
  throw "vcpkg 目标架构不匹配：$env:VCPKG_TARGET_TRIPLET。"
}
$env:VCPKG_DEFAULT_TRIPLET = $triplet
$env:VCPKG_TARGET_TRIPLET = $triplet

$flutterBat = Join-Path $workspace '.tools\flutter\bin\flutter.bat'
if (-not (Test-Path $flutterBat)) {
  $flutterCommand = Get-Command flutter -ErrorAction SilentlyContinue
  if ($null -eq $flutterCommand) { throw '未找到 Flutter。' }
  $flutterBat = $flutterCommand.Source
}

$git = Get-Command git -ErrorAction SilentlyContinue
if ($null -eq $git) { throw '未找到 git。' }
$python = Get-Command python -ErrorAction SilentlyContinue
if ($null -eq $python) { throw '未找到 python，无法生成源码清单。' }
$commit = (& git -C $workspace rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') {
  throw '无法读取 Git 提交。'
}
$dirty = (& git -C $workspace status --porcelain) -join "`n"
if (-not $AllowDirty -and $dirty) {
  throw ("工作区存在未提交改动；候选包必须绑定干净源码。`n" + $dirty)
}

if (-not $SkipChecks) {
  & (Join-Path $PSScriptRoot 'check-windows.ps1')
  if ($LASTEXITCODE -ne 0) { throw 'Windows Dart/Flutter 检查失败。' }
  & (Join-Path $PSScriptRoot 'check-windows-native.ps1')
  if ($LASTEXITCODE -ne 0) { throw 'Windows 原生检查失败。' }
}

$pubspec = Get-Content (Join-Path $workspace 'clients\windows\pubspec.yaml') -Raw
$versionMatch = [regex]::Match(
  $pubspec, '(?m)^version:\s*([0-9]+)\.([0-9]+)\.([0-9]+)\+([0-9]+)')
if (-not $versionMatch.Success) { throw '无法读取 pubspec 版本。' }
$nameVersion = "$($versionMatch.Groups[1].Value).$($versionMatch.Groups[2].Value).$($versionMatch.Groups[3].Value)"
$build = if ($BuildNumber -gt 0) { $BuildNumber } else { [int]$versionMatch.Groups[4].Value }
if ($build -lt 0 -or $build -gt 65535) { throw '构建号必须位于 0-65535，才能写入 PE 版本。' }
$fullVersion = "$nameVersion+$build"
$releaseName = "ZClip-windows-$Architecture-$fullVersion"
$appRoot = Join-Path $workspace 'clients\windows'
$configDir = switch ($Mode) {
  'debug' { 'Debug' }
  'profile' { 'Profile' }
  default { 'Release' }
}
$buildRoot = Join-Path $appRoot "build\windows\$Architecture"
if (Test-Path $buildRoot) { Remove-Item $buildRoot -Recurse -Force }

Push-Location $appRoot
try {
  $flutterArguments = @(
    'build', 'windows', "--$Mode",
    '--build-name', $nameVersion,
    '--build-number', "$build"
  )
  & $flutterBat @flutterArguments
  if ($LASTEXITCODE -ne 0) { throw 'Flutter Windows 构建失败。' }
} finally {
  Pop-Location
}

$bundle = Join-Path $appRoot "build\windows\$Architecture\runner\$configDir"
$exe = Join-Path $bundle 'zclip_windows.exe'
if (-not (Test-Path $exe)) { throw "未找到确定路径的构建产物：$exe" }
$requiredBundleFiles = @(
  'flutter_windows.dll',
  'data\icudtl.dat',
  'data\flutter_assets\AssetManifest.bin'
)
if ($Mode -eq 'debug') {
  $requiredBundleFiles += 'data\flutter_assets\kernel_blob.bin'
} else {
  $requiredBundleFiles += 'data\app.so'
}
foreach ($relative in $requiredBundleFiles) {
  if (-not (Test-Path (Join-Path $bundle $relative))) {
    throw "构建产物缺少必需文件：$relative"
  }
}
if ($Mode -ne 'debug' -and
    (Test-Path (Join-Path $bundle 'data\flutter_assets\kernel_blob.bin'))) {
  throw 'Release/Profile 构建混入 JIT kernel，不能作为候选包。'
}

. (Join-Path $PSScriptRoot 'windows-pe.ps1')

$expectedMachine = if ($Architecture -eq 'arm64') { 0xAA64 } else { 0x8664 }
Assert-PeArchitecture -Path $exe -Expected $expectedMachine
Assert-PeArchitecture -Path (Join-Path $bundle 'flutter_windows.dll') -Expected $expectedMachine
# 链接期 LNK4098 只是告警；调试运行库会真实进入候选包，必须按导入表拦截。
# 先把完整导入清单打进日志，失败时无需再跑一轮才能定位来源。
Write-Host ("可执行文件导入：" + ((Get-PeImportName -Path $exe) -join ', '))
if ($Mode -ne 'debug') {
  foreach ($dll in @(Get-ChildItem $bundle -Filter '*.dll' -Recurse)) {
    Write-Host ("$($dll.Name) 导入：" + ((Get-PeImportName -Path $dll.FullName) -join ', '))
  }
  Assert-NoDebugRuntime -Path $exe
  foreach ($dll in Get-ChildItem $bundle -Filter '*.dll' -Recurse) {
    Assert-NoDebugRuntime -Path $dll.FullName
  }
}
$versionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
if ($versionInfo.FileVersion.Trim() -ne $fullVersion) {
  throw ("PE 文件版本不匹配：期望 {0}，实际 {1}。" -f
    $fullVersion, $versionInfo.FileVersion)
}

# 运行库必须与目标架构一致；VS2022 使用 VC143，VS2026 使用 VC145。
$redistArch = if ($Architecture -eq 'arm64') { 'arm64' } else { 'x64' }
$runtimeCandidates = @()
if ($env:VCToolsRedistDir) {
  $runtimeCandidates += Get-ChildItem (Join-Path $env:VCToolsRedistDir $redistArch) `
    -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'Microsoft.VC*.CRT' }
}
if ($runtimeCandidates.Count -eq 0) {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (Test-Path $vswhere) {
    $vsPath = (& $vswhere -latest -products * -property installationPath)
    if ($vsPath) {
      $runtimeCandidates = Get-ChildItem (Join-Path $vsPath 'VC\Redist\MSVC') -Directory `
        -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object {
          Get-ChildItem (Join-Path $_.FullName $redistArch) -Directory `
            -ErrorAction SilentlyContinue
        } |
        Where-Object { $_.Name -like 'Microsoft.VC*.CRT' }
    }
  }
}
$runtime = $runtimeCandidates |
  Where-Object {
    (Test-Path (Join-Path $_.FullName 'msvcp140.dll')) -and
    (Test-Path (Join-Path $_.FullName 'vcruntime140.dll'))
  } |
  Select-Object -First 1
if ($null -eq $runtime) {
  throw "未找到 $redistArch 的 MSVC 运行库；不能生成可独立运行的候选包。"
}
$runtime = $runtime.FullName
$runtimeNames = @(Get-ChildItem $runtime -Filter '*.dll' | Select-Object -ExpandProperty Name)
if (-not ($runtimeNames | Where-Object { $_ -like 'msvcp*.dll' })) {
  throw "MSVC 运行库缺少 msvcp*.dll：$runtime"
}
if (-not ($runtimeNames | Where-Object { $_ -like 'vcruntime*.dll' })) {
  throw "MSVC 运行库缺少 vcruntime*.dll：$runtime"
}

$dist = Join-Path $workspace 'dist\windows'
$staging = Join-Path $dist "staging-$releaseName"
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
New-Item -ItemType Directory -Path $staging | Out-Null
Copy-Item -Path (Join-Path $bundle '*') -Destination $staging -Recurse -Force
Copy-Item (Join-Path $runtime '*.dll') -Destination $staging -Force
foreach ($dll in Get-ChildItem $staging -Filter '*.dll' -Recurse) {
  Assert-PeArchitecture -Path $dll.FullName -Expected $expectedMachine
  if ($Mode -ne 'debug') {
    Assert-NoDebugRuntime -Path $dll.FullName
  }
}

$licenseDir = Join-Path $staging 'licenses'
New-Item -ItemType Directory -Path $licenseDir | Out-Null
$licenseSources = [ordered]@{
  'mdns-LICENSE.txt' = Join-Path $workspace 'clients\windows\native\third_party\mdns\LICENSE'
  'THIRD_PARTY.md' = Join-Path $workspace 'clients\windows\THIRD_PARTY.md'
}
foreach ($port in @('openssl', 'sqlite3', 'nlohmann-json')) {
  $licenseSources["$port-copyright.txt"] =
    Join-Path $env:VCPKG_INSTALLED_DIR "$triplet\share\$port\copyright"
}
foreach ($entry in $licenseSources.GetEnumerator()) {
  if (-not (Test-Path $entry.Value)) {
    throw "缺少许可证文本：$($entry.Value)"
  }
  Copy-Item $entry.Value (Join-Path $licenseDir $entry.Key) -Force
}

$manifestPath = Join-Path $dist 'release-source-manifest.json'
python (Join-Path $workspace 'scripts\source-manifest.py') `
  --output 'dist/windows/release-source-manifest.json' `
  --commit $commit --version $fullVersion `
  --architecture $Architecture --mode $Mode
if ($LASTEXITCODE -ne 0) { throw '源码清单生成失败。' }
$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
if ($manifest.aggregate_sha256 -notmatch '^[0-9a-f]{64}$') {
  throw '源码清单聚合摘要无效。'
}
Copy-Item $manifestPath (Join-Path $staging 'source-manifest.json') -Force
$manifestHash = (Get-FileHash (Join-Path $staging 'source-manifest.json') `
  -Algorithm SHA256).Hash.ToLowerInvariant()

$zip = Join-Path $dist "$releaseName.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zip `
  -CompressionLevel Optimal
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()

$release = [ordered]@{
  schema_version = 2
  version = $fullVersion
  build_name = $nameVersion
  build_number = $build
  architecture = $Architecture
  mode = $Mode
  build_host = "$hostArch-windows"
  commit = $commit
  dirty = [bool]$dirty
  pe_machine = ('0x{0:X4}' -f $expectedMachine)
  pe_file_version = $versionInfo.FileVersion.Trim()
  zip_name = (Split-Path $zip -Leaf)
  zip_sha256 = $hash
  source_manifest = 'source-manifest.json'
  source_manifest_sha256 = $manifestHash
  source_manifest_aggregate = $manifest.aggregate_sha256
  signature = 'unsigned'
}
$release | ConvertTo-Json -Depth 5 |
  Set-Content (Join-Path $dist "release-$Architecture.json") -Encoding UTF8
"$hash  $releaseName.zip" |
  Out-File (Join-Path $dist "SHA256SUMS-$Architecture") -Encoding ASCII
Remove-Item $staging -Recurse -Force
Write-Host "Release: $zip"
Write-Host "SHA256: $hash"
Write-Host "Source manifest SHA256: $manifestHash"
Write-Host "Source aggregate SHA256: $($manifest.aggregate_sha256)"
