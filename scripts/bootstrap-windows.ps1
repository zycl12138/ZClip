# 引导 Windows x64/ARM64 构建环境；任何原生命令失败必须立即终止。
[CmdletBinding()]
param(
  [switch]$SkipVcpkg,
  [string]$VcpkgRoot = $env:VCPKG_ROOT
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'x64' }
  'ARM64' { 'arm64' }
  default { throw "不支持的宿主架构：$env:PROCESSOR_ARCHITECTURE" }
}
$triplet = "$arch-windows-static-md"
$vcpkgBaseline = '817892b0ecbc6af994dd6df999c73faf795adbf2'
$overlayPorts = Join-Path $workspace 'clients\windows\vcpkg-ports'
$toolsDir = Join-Path $workspace '.tools'
# vcpkg 会在安装根目录下自动追加 triplet，不能在这里重复追加。
$installedDir = Join-Path $toolsDir 'vcpkg_installed'
$envFile = Join-Path $toolsDir 'windows-env.ps1'

if (-not (Test-Path $toolsDir)) {
  New-Item -ItemType Directory -Path $toolsDir | Out-Null
}

$flutterBat = Join-Path $toolsDir 'flutter\bin\flutter.bat'
if (-not (Test-Path $flutterBat)) {
  $flutter = Get-Command flutter -ErrorAction SilentlyContinue
  if ($null -eq $flutter) {
    throw '未找到 Flutter。请先安装固定 Flutter 到 .tools\flutter 或 PATH。'
  }
  $flutterBat = $flutter.Source
}

$git = Get-Command git -ErrorAction SilentlyContinue
if ($null -eq $git) { throw '未找到 git。' }
$python = Get-Command python -ErrorAction SilentlyContinue
if ($null -eq $python) { throw '未找到 python，发布源码清单需要 Python 3。' }

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path $vswhere) {
  $visualStudio = & $vswhere -latest -products * -property installationPath
  if ($LASTEXITCODE -ne 0 -or -not $visualStudio) {
    throw '未找到 Visual Studio。'
  }
  $vsVersion = & $vswhere -latest -products * -property installationVersion
  Write-Host "Visual Studio: $visualStudio ($vsVersion)"
} else {
  throw '未找到 vswhere，无法确认 Visual Studio 工具链。'
}

if (-not $SkipVcpkg) {
  if (-not $VcpkgRoot) {
    $VcpkgRoot = Join-Path $toolsDir 'vcpkg'
  }
  if (-not (Test-Path (Join-Path $VcpkgRoot '.git'))) {
    & git clone https://github.com/microsoft/vcpkg.git $VcpkgRoot
    if ($LASTEXITCODE -ne 0) { throw 'git clone vcpkg 失败。' }
  }
  $head = & git -C $VcpkgRoot rev-parse HEAD
  if ($LASTEXITCODE -ne 0) { throw '无法读取 vcpkg 当前提交。' }
  if ($head.Trim() -ne $vcpkgBaseline) {
    & git -C $VcpkgRoot checkout $vcpkgBaseline
    if ($LASTEXITCODE -ne 0) { throw "vcpkg 无法切换到固定基线 $vcpkgBaseline。" }
    $head = & git -C $VcpkgRoot rev-parse HEAD
    if ($head.Trim() -ne $vcpkgBaseline) { throw 'vcpkg 基线校验失败。' }
  }
  $vcpkgExe = Join-Path $VcpkgRoot 'vcpkg.exe'
  if (-not (Test-Path $vcpkgExe)) {
    & (Join-Path $VcpkgRoot 'bootstrap-vcpkg.bat') -disableMetrics
    if ($LASTEXITCODE -ne 0) { throw 'vcpkg 自举失败。' }
  }
  & $vcpkgExe install `
    "--triplet=$triplet" `
    "--x-manifest-root=$workspace\clients\windows" `
    "--x-install-root=$installedDir" `
    "--overlay-ports=$overlayPorts"
  if ($LASTEXITCODE -ne 0) { throw 'vcpkg 依赖安装失败。' }
}

Push-Location $workspace
try {
  & $flutterBat pub get
  if ($LASTEXITCODE -ne 0) { throw 'Flutter pub get 失败。' }
} finally {
  Pop-Location
}

# 在所有步骤成功后一次性写入环境文件；使用显式字符串拼接避免变量歧义。
$envLines = @(
  ('$env:VCPKG_ROOT = "' + $VcpkgRoot + '"'),
  ('$env:VCPKG_DEFAULT_TRIPLET = "' + $triplet + '"'),
  ('$env:VCPKG_TARGET_TRIPLET = "' + $triplet + '"'),
  ('$env:VCPKG_INSTALLED_DIR = "' + $installedDir + '"'),
  ('$env:VCPKG_OVERLAY_PORTS = "' + $overlayPorts + '"'),
  ('$env:PATH = "' + $VcpkgRoot + ';" + $env:PATH')
)
Set-Content -Path $envFile -Value $envLines -Encoding UTF8
$written = Get-Content $envFile -Raw
if ($written -notmatch [regex]::Escape($triplet) -or $written -match '\$triplet') {
  throw 'windows-env.ps1 的 triplet 未正确展开。'
}

$env:VCPKG_ROOT = $VcpkgRoot
$env:VCPKG_DEFAULT_TRIPLET = $triplet
$env:VCPKG_TARGET_TRIPLET = $triplet
$env:VCPKG_INSTALLED_DIR = $installedDir
$env:VCPKG_OVERLAY_PORTS = $overlayPorts

Write-Host "Windows 工具链已准备：arch=$arch triplet=$triplet"
Write-Host "vcpkg baseline: $vcpkgBaseline"
Write-Host "openSSL overlay: $overlayPorts\openssl (3.5.9)"
Write-Host "后续 PowerShell 会话请先执行：. $envFile"
