# 构建单架构 Windows Release ZIP；校验宿主架构，拒绝错误架构标记。
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')]
  [string]$Architecture = 'x64',
  [ValidateSet('debug', 'profile', 'release')]
  [string]$Mode = 'release',
  [int]$BuildNumber = 0,
  [switch]$SkipChecks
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
$triplet = "$Architecture-windows-static-md"
$env:VCPKG_DEFAULT_TRIPLET = $triplet
$env:VCPKG_TARGET_TRIPLET = $triplet
$flutterBat = Join-Path $workspace '.tools\flutter\bin\flutter.bat'
if (-not (Test-Path $flutterBat)) { $flutterBat = (Get-Command flutter).Source }

if (-not $SkipChecks) {
  & (Join-Path $PSScriptRoot 'check-windows.ps1')
  if ($LASTEXITCODE -ne 0) { throw 'Windows Dart/Flutter 检查失败。' }
  & (Join-Path $PSScriptRoot 'check-windows-native.ps1')
  if ($LASTEXITCODE -ne 0) { throw 'Windows 原生检查失败。' }
}

Push-Location (Join-Path $workspace 'clients\windows')
try {
  $flutterArguments = switch ($Mode) {
    'debug' { @('build', 'windows', '--debug') }
    'profile' { @('build', 'windows', '--profile') }
    default { @('build', 'windows', '--release') }
  }
  & $flutterBat @flutterArguments
  if ($LASTEXITCODE -ne 0) { throw 'Flutter Windows 构建失败。' }
} finally {
  Pop-Location
}

$searchRoots = @(
  (Join-Path $workspace 'clients\windows\build\windows'),
  (Join-Path $workspace 'build\windows')
) | Where-Object { Test-Path $_ }
$exe = $null
foreach ($searchRoot in $searchRoots) {
  $candidate = Get-ChildItem -Path $searchRoot -Recurse -Filter 'zclip_windows.exe' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($null -ne $candidate) { $exe = $candidate; break }
}
if ($null -eq $exe) { throw '未找到构建产物 zclip_windows.exe。' }

function Get-PeMachine([string]$Path) {
  $stream = [System.IO.File]::OpenRead($Path)
  try {
    $reader = New-Object System.IO.BinaryReader($stream)
    $stream.Position = 0x3C
    $peOffset = $reader.ReadInt32()
    $stream.Position = $peOffset
    if ($reader.ReadUInt32() -ne 0x00004550) { throw '不是有效 PE 文件。' }
    return $reader.ReadUInt16()
  } finally {
    $stream.Dispose()
  }
}

$machine = Get-PeMachine $exe.FullName
$expected = if ($Architecture -eq 'arm64') { 0xAA64 } else { 0x8664 }
if ($machine -ne $expected) {
  throw ("PE 架构不匹配：期望 0x{0:X4}，实际 0x{1:X4}" -f $expected, $machine)
}

$pubspec = Get-Content (Join-Path $workspace 'clients\windows\pubspec.yaml') -Raw
$versionMatch = [regex]::Match($pubspec, '(?m)^version:\s*([0-9]+\.[0-9]+\.[0-9]+)\+([0-9]+)')
if (-not $versionMatch.Success) { throw '无法读取 pubspec 版本。' }
$version = $versionMatch.Groups[1].Value
$build = if ($BuildNumber -gt 0) { $BuildNumber } else { [int]$versionMatch.Groups[2].Value }
$releaseName = "ZClip-windows-$Architecture-$version+$build"
$dist = Join-Path $workspace 'dist\windows'
$staging = Join-Path $dist "staging-$releaseName"
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
New-Item -ItemType Directory -Path $staging | Out-Null

$bundle = $exe.Directory.FullName
Copy-Item -Path (Join-Path $bundle '*') -Destination $staging -Recurse -Force

# 附带 MSVC 运行库，使未安装开发工具的机器可以运行。
$redistArch = if ($Architecture -eq 'arm64') { 'arm64' } else { 'x64' }
$runtime = $null
if ($env:VCToolsRedistDir) {
  $candidate = Join-Path $env:VCToolsRedistDir "$redistArch\Microsoft.VC143.CRT"
  if (Test-Path $candidate) { $runtime = $candidate }
}
if (-not $runtime) {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (Test-Path $vswhere) {
    $vsPath = & $vswhere -latest -products * -property installationPath
    if ($vsPath) {
      $runtime = Get-ChildItem (Join-Path $vsPath 'VC\Redist\MSVC') -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName "$redistArch\Microsoft.VC143.CRT" } |
        Where-Object { Test-Path $_ } |
        Select-Object -First 1
    }
  }
}
if ($runtime) {
  Copy-Item (Join-Path $runtime '*.dll') -Destination $staging -Force
} else {
  Write-Warning '未找到 VC143 运行库，不能把该 ZIP 视为可在无开发工具环境运行。'
}

$licenseDir = Join-Path $staging 'licenses'
New-Item -ItemType Directory -Path $licenseDir | Out-Null
Copy-Item (Join-Path $workspace 'clients\windows\native\third_party\mdns\LICENSE') `
  (Join-Path $licenseDir 'mdns-LICENSE.txt') -Force
Copy-Item (Join-Path $workspace 'doc\windows\third-party.md') `
  (Join-Path $licenseDir 'THIRD_PARTY.md') -Force -ErrorAction SilentlyContinue
$portLicenses = Join-Path $workspace ".tools\vcpkg_installed\$triplet\share"
foreach ($port in @('openssl', 'sqlite3', 'nlohmann-json')) {
  $copyright = Join-Path $portLicenses "$port\copyright"
  if (Test-Path $copyright) {
    Copy-Item $copyright (Join-Path $licenseDir "$port-copyright.txt") -Force
  } else {
    Write-Warning "缺少 vcpkg 许可证文本：$copyright"
  }
}

$zip = Join-Path $dist "$releaseName.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zip -CompressionLevel Optimal
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()

$manifest = Join-Path $workspace 'doc\windows\qa\release-source-manifest.json'
python (Join-Path $workspace 'scripts\source-manifest.py') --output $manifest
$manifestHash = (Get-FileHash $manifest -Algorithm SHA256).Hash.ToLowerInvariant()

$release = [ordered]@{
  version = "$version+$build"
  architecture = $Architecture
  build_host = "$hostArch-windows"
  mode = $Mode
  pe_machine = ('0x{0:X4}' -f $machine)
  zip_sha256 = $hash
  signature = 'unsigned'
  source_manifest = $manifest
  source_manifest_sha256 = $manifestHash
  built_at = (Get-Date).ToUniversalTime().ToString('o')
}
$release | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $dist "release-$Architecture.json") -Encoding UTF8
"$hash  $releaseName.zip" | Out-File (Join-Path $dist 'SHA256SUMS') -Append -Encoding ASCII
Remove-Item $staging -Recurse -Force
Write-Host "Release: $zip"
Write-Host "SHA256: $hash"
Write-Host "Source manifest SHA256: $manifestHash"
