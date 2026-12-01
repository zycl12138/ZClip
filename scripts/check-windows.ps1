# 执行 Windows 侧 Dart/Flutter 格式、静态分析和单元测试。
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$envFile = Join-Path $workspace '.tools\windows-env.ps1'
if (Test-Path $envFile) { . $envFile }

$flutterBat = Join-Path $workspace '.tools\flutter\bin\flutter.bat'
if (-not (Test-Path $flutterBat)) {
  $flutterBat = (Get-Command flutter).Source
}
$dartBat = Join-Path (Split-Path $flutterBat) 'dart.bat'
if (-not (Test-Path $dartBat)) { $dartBat = (Get-Command dart).Source }

Push-Location $workspace
try {
  # 先解析所有脚本 AST，避免语法绑定问题拖到构建阶段才暴露。
  & (Join-Path $PSScriptRoot 'check-powershell.ps1')
  if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw 'PowerShell 静态检查失败。' }
  & (Join-Path $PSScriptRoot 'tests\smoke_render_test.ps1')
  & $dartBat --suppress-analytics format --output=none --set-exit-if-changed clients packages
  if ($LASTEXITCODE -ne 0) { throw 'Dart 格式检查失败。' }
  & $flutterBat analyze --no-pub
  if ($LASTEXITCODE -ne 0) { throw 'Flutter 静态分析失败。' }

  $targets = @(
    'clients/windows',
    'packages/zclip_ui',
    'packages/zclip_desktop',
    'packages/zclip_core'
  )
  foreach ($target in $targets) {
    Push-Location (Join-Path $workspace $target)
    try {
      if ($target -eq 'packages/zclip_core') {
        & $dartBat --suppress-analytics test
      } else {
        & $flutterBat test --no-pub
      }
      if ($LASTEXITCODE -ne 0) { throw "测试失败：$target" }
    } finally {
      Pop-Location
    }
  }
} finally {
  Pop-Location
}

Write-Host 'Windows Dart/Flutter 检查通过。'
