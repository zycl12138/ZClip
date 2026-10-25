# 启动 Windows 调试构建；不会打包或修改 macOS 产物。
[CmdletBinding()]
param(
  [string]$DeviceId = ''
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$envFile = Join-Path $workspace '.tools\windows-env.ps1'
if (Test-Path $envFile) { . $envFile }
$flutterBat = Join-Path $workspace '.tools\flutter\bin\flutter.bat'
if (-not (Test-Path $flutterBat)) { $flutterBat = (Get-Command flutter).Source }
$arguments = @('run', '-d')
if ($DeviceId) { $arguments += $DeviceId.Trim() } else { $arguments += 'windows' }

Push-Location (Join-Path $workspace 'clients\windows')
try {
  & $flutterBat @arguments
} finally {
  Pop-Location
}
