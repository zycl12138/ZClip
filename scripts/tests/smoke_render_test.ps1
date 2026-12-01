# 使用生成的内存位图检查冒烟截图判定，不启动应用、不访问数据库或桌面。
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$zclipSmoke = Join-Path $PSScriptRoot '../smoke-windows-release.ps1'
$zclipTokens = $null
$zclipErrors = $null
$zclipAst = [System.Management.Automation.Language.Parser]::ParseFile(
  $zclipSmoke, [ref]$zclipTokens, [ref]$zclipErrors)
if ($zclipErrors.Count -ne 0) { throw '冒烟脚本解析失败' }
# 只加载被测纯函数，禁止执行脚本的应用启动和截图部分。
$zclipFunction = $zclipAst.Find({
  param($node)
  $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Get-RenderSample'
}, $true)
if ($null -eq $zclipFunction) { throw '未找到截图判定函数' }
. ([scriptblock]::Create($zclipFunction.Extent.Text))

$zclipCases = @(
  @{ Name = '全黑首帧'; Background = 'Black'; Corner = $false; Content = $false; Expected = $false },
  @{ Name = '全白首帧'; Background = 'White'; Corner = $false; Content = $false; Expected = $false },
  @{ Name = '只有圆角的黑帧'; Background = 'Black'; Corner = $true; Content = $false; Expected = $false },
  @{ Name = '左上角异色且有正文'; Background = 'Black'; Corner = $true; Content = $true; Expected = $true },
  @{ Name = '浅色背景含正文'; Background = 'White'; Corner = $false; Content = $true; Expected = $true },
  @{ Name = '浅色主题黑底文字'; Background = 'Black'; Corner = $false; Content = $true; Theme = 'light'; Expected = $false },
  @{ Name = '深色主题亮底文字'; Background = 'White'; Corner = $false; Content = $true; Theme = 'dark'; Expected = $false },
  @{ Name = '浅色主题正常背景'; Background = 'White'; Corner = $false; Content = $true; Theme = 'light'; Expected = $true },
  @{ Name = '深色主题正常背景'; Background = 'Black'; Corner = $false; Content = $true; Theme = 'dark'; Expected = $true }
)
foreach ($zclipCase in $zclipCases) {
  $zclipBitmap = New-Object System.Drawing.Bitmap(140, 140)
  $zclipGraphics = [System.Drawing.Graphics]::FromImage($zclipBitmap)
  try {
    $zclipGraphics.Clear([System.Drawing.Color]::FromName($zclipCase.Background))
    if ($zclipCase.Corner) { $zclipBitmap.SetPixel(0, 0, [System.Drawing.Color]::Red) }
    if ($zclipCase.Content) {
      $zclipGraphics.FillRectangle([System.Drawing.Brushes]::Gray, 35, 35, 70, 70)
    }
    $zclipTheme = if ($zclipCase.Theme) { $zclipCase.Theme } else { 'any' }
    $zclipSample = Get-RenderSample $zclipBitmap -ExpectedTheme $zclipTheme
    if (($zclipSample.Ratio -ge 0.01 -and $zclipSample.ThemeConsistent) -ne $zclipCase.Expected) {
      throw "截图判定失败：$($zclipCase.Name)，比例 $($zclipSample.Ratio)"
    }
    Write-Output "通过：$($zclipCase.Name)"
  } finally {
    $zclipGraphics.Dispose()
    $zclipBitmap.Dispose()
  }
}
Write-Output "冒烟渲染判定测试通过：$($zclipCases.Count) 项"
