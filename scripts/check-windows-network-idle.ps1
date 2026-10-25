# 运行网络空闲探针；无组、无连接时必须没有周期 select 超时唤醒。
[CmdletBinding()]
param(
  [int]$Seconds = 60
)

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
$probe = Join-Path $build 'Release\zclip_network_idle_probe.exe'
if (-not (Test-Path $probe)) {
  if (-not (Test-Path (Join-Path $build 'CMakeCache.txt'))) {
    throw '原生构建目录尚未配置；请先运行 check-windows-native.ps1。'
  }
  & cmake --build $build --config Release --target zclip_network_idle_probe
  if ($LASTEXITCODE -ne 0) { throw '网络空闲探针构建失败。' }
}
if (-not (Test-Path $probe)) { throw "未找到网络空闲探针：$probe" }
$log = Join-Path $build 'network-idle.json'
& $probe $Seconds | Tee-Object -FilePath $log
if ($LASTEXITCODE -ne 0) { throw '网络空闲探针发现周期唤醒或停止/退出未及时唤醒。' }
Write-Host "网络空闲探针通过：${Seconds}s 内无周期 select 超时，Stop 与析构均能唤醒等待线程。"
