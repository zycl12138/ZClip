# 本地/CI 共用的 PE 解析单元测试：用 MinGW 产物或现有 DLL 验证解析与调试运行库检测。
[CmdletBinding()]
param(
  [string]$FixturePath = '',
  [switch]$AllowSkip
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-pe.ps1')

$results = New-Object System.Collections.Generic.List[object]
$generatedSource = $null
$notPe = $null

function Add-Result([string]$Name, [bool]$Passed, [string]$Detail) {
  $results.Add([pscustomobject]@{ name = $Name; passed = $Passed; detail = $Detail })
  if ($Passed) {
    Write-Host "ok    $Name"
  } else {
    Write-Host "FAIL  $Name : $Detail"
  }
}

function New-MingwFixture {
  foreach ($compiler in @('x86_64-w64-mingw32-g++', 'aarch64-w64-mingw32-g++')) {
    if (Get-Command $compiler -ErrorAction SilentlyContinue) {
      $source = Join-Path ([System.IO.Path]::GetTempPath()) 'zclip_pe_fixture.cpp'
      $binary = Join-Path ([System.IO.Path]::GetTempPath()) 'zclip_pe_fixture.exe'
      Set-Content -Path $source -Value 'int main(void) { return 0; }' -Encoding ASCII
      $script:generatedSource = $source
      & $compiler '-static' '-o' $binary $source
      if ($LASTEXITCODE -ne 0 -or -not (Test-Path $binary)) { throw "$compiler 未能生成 PE 夹具。" }
      return [pscustomobject]@{
        Path = $binary
        Machine = if ($compiler -like 'aarch64*') { 0xAA64 } else { 0x8664 }
      }
    }
  }
  return $null
}

$fixture = if ($FixturePath) {
  [pscustomobject]@{ Path = $FixturePath; Machine = (Get-PeMachine -Path $FixturePath) }
} else {
  New-MingwFixture
}

if ($null -eq $fixture) {
  if ($AllowSkip) {
    Write-Host '未找到 MinGW 交叉编译器，且未提供 -FixturePath；按显式开关跳过 PE 解析用例。'
    exit 0
  }
  Write-Error '未找到 MinGW 交叉编译器，且未提供 -FixturePath；无法执行 PE 解析用例（如需跳过请显式传入 -AllowSkip）。'
  exit 1
}

try {
  $machine = Get-PeMachine -Path $fixture.Path
  Add-Result 'pe-machine' ($machine -eq $fixture.Machine) ('0x' + $machine.ToString('X4'))
  Assert-PeArchitecture -Path $fixture.Path -Expected $fixture.Machine
  Add-Result 'assert-architecture-pass' $true 'ok'

  $rejected = $false
  try {
    Assert-PeArchitecture -Path $fixture.Path -Expected 0x1
  } catch {
    $rejected = $true
  }
  Add-Result 'assert-architecture-rejects-mismatch' $rejected '应抛出架构不匹配'

  $names = @(Get-PeImportName -Path $fixture.Path)
  Add-Result 'import-names-nonempty' ($names.Count -gt 0) ($names -join ', ')
  $kernel = @($names | Where-Object { $_ -like 'kernel32*' })
  Add-Result 'import-kernel32' ($kernel.Count -eq 1) ($kernel -join ', ')

  $debug = @(Test-PeDebugRuntimeName -Names @('ucrtbased.dll', 'VCRUNTIME140D.dll', 'msvcp140d.dll', 'vcruntime140.dll'))
  Add-Result 'debug-runtime-detected' ($debug.Count -eq 3) ($debug -join ', ')
  Add-Result 'release-runtime-not-flagged' ((Test-PeDebugRuntimeName -Names @('vcruntime140.dll', 'msvcp140.dll')).Count -eq 0) 'ok'
  Assert-NoDebugRuntime -Path $fixture.Path
  Add-Result 'assert-no-debug-runtime-pass' $true 'ok'

  $notPe = Join-Path ([System.IO.Path]::GetTempPath()) 'zclip_not_pe.txt'
  Set-Content -Path $notPe -Value 'not a portable executable' -Encoding ASCII
  $threw = $false
  try {
    Get-PeMachine -Path $notPe | Out-Null
  } catch {
    $threw = $true
  }
  Add-Result 'rejects-non-pe' $threw '应拒绝非 PE 文件'
} finally {
  if (-not $FixturePath) {
    Remove-Item $fixture.Path -Force -ErrorAction SilentlyContinue
  }
  if ($generatedSource) {
    Remove-Item $generatedSource -Force -ErrorAction SilentlyContinue
  }
  if ($notPe) {
    Remove-Item $notPe -Force -ErrorAction SilentlyContinue
  }
}

$failed = @($results | Where-Object { -not $_.passed })
[pscustomobject]@{
  schema_version = 1
  fixture = (Split-Path $fixture.Path -Leaf)
  total = $results.Count
  failed = $failed.Count
} | ConvertTo-Json
if ($failed.Count -gt 0) { exit 1 }
