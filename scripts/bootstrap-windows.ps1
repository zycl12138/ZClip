# 引导 Windows x64/ARM64 构建环境；只修改仓库内 .tools，不修改全局配置。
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

if (-not (Test-Path (Join-Path $workspace '.tools'))) {
  New-Item -ItemType Directory -Path (Join-Path $workspace '.tools') | Out-Null
}

$flutterBat = Join-Path $workspace '.tools\flutter\bin\flutter.bat'
if (-not (Test-Path $flutterBat)) {
  $flutter = Get-Command flutter -ErrorAction SilentlyContinue
  if ($null -eq $flutter) {
    throw '未找到 Flutter。请先安装 Flutter 3.47.7 到 .tools\flutter 或 PATH。'
  }
  $flutterBat = $flutter.Source
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path $vswhere) {
  $visualStudio = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if (-not $visualStudio) {
    throw '未找到带 Desktop C++ 工作负载的 Visual Studio。'
  }
  Write-Host "Visual Studio: $visualStudio"
} else {
  Write-Warning '未找到 vswhere，继续假设 Visual Studio 已安装。'
}

if (-not $SkipVcpkg) {
  if (-not $VcpkgRoot) {
    $VcpkgRoot = Join-Path $workspace '.tools\vcpkg'
  }
  if (-not (Test-Path (Join-Path $VcpkgRoot 'vcpkg.exe'))) {
    if (-not (Test-Path (Join-Path $VcpkgRoot '.git'))) {
      git clone https://github.com/microsoft/vcpkg.git $VcpkgRoot
    }
    git -C $VcpkgRoot checkout $vcpkgBaseline
    & (Join-Path $VcpkgRoot 'bootstrap-vcpkg.bat') -disableMetrics
  }
  & (Join-Path $VcpkgRoot 'vcpkg.exe') install `
    --triplet $triplet `
    --x-manifest-root="$workspace\clients\windows" `
    --x-install-root="$workspace\.tools\vcpkg_installed\$triplet"
}

$envFile = Join-Path $workspace '.tools\windows-env.ps1'
@"
`$env:VCPKG_ROOT = '$VcpkgRoot'
`$env:VCPKG_DEFAULT_TRIPLET = '$triplet'
`$env:VCPKG_TARGET_TRIPLET = '$triplet'
`$env:VCPKG_INSTALLED_DIR = '$workspace\.tools\vcpkg_installed\$triplet'
`$env:PATH = '$VcpkgRoot;' + `$env:PATH
"@ | Set-Content -Path $envFile -Encoding UTF8

Push-Location $workspace
try {
  & $flutterBat pub get
} finally {
  Pop-Location
}

Write-Host "Windows 工具链已准备：arch=$arch triplet=$triplet"
Write-Host "后续 PowerShell 会话请先执行：. $envFile"
