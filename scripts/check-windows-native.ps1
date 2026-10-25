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
$build = Join-Path $workspace "build\windows-native-$triplet"

cmake -S (Join-Path $workspace 'clients\windows\native') -B $build `
  -G 'Visual Studio 17 2022' -A $arch `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=$triplet `
  -DVCPKG_MANIFEST_DIR="$workspace\clients\windows" `
  -DBUILD_TESTING=ON
if ($LASTEXITCODE -ne 0) { throw '原生 CMake 配置失败。' }
cmake --build $build --config Debug --target zclip_native_tests
if ($LASTEXITCODE -ne 0) { throw '原生测试构建失败。' }
ctest --test-dir $build -C Debug --output-on-failure
if ($LASTEXITCODE -ne 0) { throw '原生单元测试失败。' }
Write-Host 'Windows 原生单元测试通过。'
