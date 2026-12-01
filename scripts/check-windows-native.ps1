# 构建并运行 Windows 原生 C++ 单元测试；不启动窗口或访问用户剪贴板。
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$envFile = Join-Path $workspace '.tools\windows-env.ps1'
if (Test-Path $envFile) { . $envFile }
if (-not $env:VCPKG_ROOT) { throw '请先运行 bootstrap-windows.ps1。' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'x64' }
  'ARM64' { 'arm64' }
  default { throw "不支持的宿主架构：$env:PROCESSOR_ARCHITECTURE" }
}
$triplet = "$arch-windows-static-md"
$overlayPorts = Join-Path $workspace 'clients\windows\vcpkg-ports'
$build = Join-Path $workspace "build\windows-native-$triplet"
$env:VCPKG_TARGET_TRIPLET = $triplet
$env:VCPKG_DEFAULT_TRIPLET = $triplet
$env:VCPKG_OVERLAY_PORTS = $overlayPorts

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw '未找到 vswhere，无法选择 Visual Studio 生成器。' }
$vsVersion = & $vswhere -latest -products * -property installationVersion
if ($LASTEXITCODE -ne 0 -or -not $vsVersion) { throw '未找到 Visual Studio。' }
$vsMajor = [int]($vsVersion.Split('.')[0])
$generator = switch ($vsMajor) {
  18 { 'Visual Studio 18 2026' }
  17 { 'Visual Studio 17 2022' }
  16 { 'Visual Studio 16 2019' }
  default { $null }
}
if (-not $generator) { throw "无法将 Visual Studio $vsVersion 映射到 CMake 生成器。" }

$cmakeArgs = @(
  '-S', (Join-Path $workspace 'clients\windows\native'),
  '-B', $build,
  '--fresh',
  '-G', $generator,
  '-A', $(if ($arch -eq 'arm64') { 'ARM64' } else { 'x64' }),
  "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake",
  "-DVCPKG_TARGET_TRIPLET=$triplet",
  "-DVCPKG_MANIFEST_DIR=$workspace\clients\windows",
  "-DVCPKG_OVERLAY_PORTS=$overlayPorts",
  '-DBUILD_TESTING=ON'
)
if ($env:VCPKG_INSTALLED_DIR) {
  $cmakeArgs += "-DVCPKG_INSTALLED_DIR=$env:VCPKG_INSTALLED_DIR"
}
& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw '原生 CMake 配置失败。' }

$cacheFile = Join-Path $build 'CMakeCache.txt'
if (-not (Test-Path $cacheFile)) { throw 'CMake 未生成 CMakeCache.txt。' }
$cache = Get-Content $cacheFile -Raw
$tripletLine = [regex]::Match($cache, '(?m)^VCPKG_TARGET_TRIPLET:[^=]+=(.*)$')
if (-not $tripletLine.Success -or $tripletLine.Groups[1].Value.Trim() -ne $triplet) {
  throw "CMakeCache 中的 VCPKG_TARGET_TRIPLET 不是 $triplet。"
}
if ($cache -notmatch [regex]::Escape($overlayPorts)) {
  throw 'CMakeCache 未记录 OpenSSL overlay port 路径。'
}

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

$expectedMachine = if ($arch -eq 'arm64') { 0xAA64 } else { 0x8664 }
$summary = [ordered]@{
  architecture = $arch
  triplet = $triplet
  generator = $generator
  visual_studio = $vsVersion
  cmake_toolchain = "$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
  overlay_ports = $overlayPorts
  configurations = @{}
}

foreach ($configuration in @('Debug', 'Release')) {
  & cmake --build $build --config $configuration --target zclip_native_tests
  if ($LASTEXITCODE -ne 0) { throw "原生测试构建失败：$configuration" }
  $testExe = Get-ChildItem -Path $build -Recurse -Filter 'zclip_native_tests.exe' |
    Where-Object { $_.FullName -match [regex]::Escape("\$configuration\") } |
    Select-Object -First 1
  if ($null -eq $testExe) { throw "未找到 $configuration 测试可执行文件。" }
  $machine = Get-PeMachine $testExe.FullName
  if ($machine -ne $expectedMachine) {
    throw ("测试可执行文件 PE 架构不匹配：期望 0x{0:X4}，实际 0x{1:X4}" -f $expectedMachine, $machine)
  }
  & ctest --test-dir $build -C $configuration --output-on-failure 2>&1 |
    Tee-Object -FilePath (Join-Path $build "ctest-$configuration.txt")
  if ($LASTEXITCODE -ne 0) { throw "原生单元测试失败：$configuration" }
  $summary.configurations[$configuration] = [ordered]@{
    pe_machine = ('0x{0:X4}' -f $machine)
    tests = 'pass'
  }
}

$cmakeVersion = (& cmake --version | Select-Object -First 1)
$summary['cmake'] = $cmakeVersion
$summary['host_processor'] = $env:PROCESSOR_ARCHITECTURE
$summary | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $build 'native-check.json') -Encoding UTF8
Write-Host 'Windows 原生单元测试通过（Debug/Release）。'
