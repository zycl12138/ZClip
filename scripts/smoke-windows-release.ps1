# 启动候选包并采集真实 Windows 主窗口的存在性与渲染样本；不读取剪贴板、不写业务数据。
# 截图只覆盖应用自己的窗口，避免把 CI 桌面上的其它窗口内容写入证据。
[CmdletBinding()]
param(
  [ValidateSet('x64', 'arm64')]
  [string]$Architecture = 'x64',
  [string]$ZipPath = '',
  [ValidateSet('any', 'light', 'dark')]
  [string]$ExpectedTheme = 'any',
  [int]$WaitSeconds = 25,
  [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$hostArch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'x64' }
  'ARM64' { 'arm64' }
  default { throw "不支持的宿主架构：$env:PROCESSOR_ARCHITECTURE" }
}
if ($hostArch -ne $Architecture) {
  throw "冒烟宿主架构 $hostArch 与目标 $Architecture 不一致。"
}
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ZclipWin32Probe {
  [StructLayout(LayoutKind.Sequential)]
  public struct Rect { public int Left; public int Top; public int Right; public int Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out Rect lpRect);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int nIndex);
}
'@

$dist = Join-Path $workspace 'dist\windows'
$outDir = if ($OutputDirectory) { $OutputDirectory } else { $dist }
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
$releaseFile = Join-Path $dist "release-$Architecture.json"
if (-not $ZipPath) {
  if (-not (Test-Path $releaseFile)) { throw '缺少 release JSON，无法定位候选包。' }
  $ZipPath = Join-Path $dist ((Get-Content $releaseFile -Raw | ConvertFrom-Json).zip_name)
}
if (-not (Test-Path $ZipPath)) { throw "ZIP 不存在：$ZipPath" }

$root = Join-Path $env:TEMP ('zclip-smoke-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root -Force | Out-Null
Expand-Archive -Path $ZipPath -DestinationPath $root -Force
$exe = Join-Path $root 'zclip_windows.exe'
if (-not (Test-Path $exe)) { throw '候选包缺少 zclip_windows.exe。' }

$result = [ordered]@{
  schema_version = 1
  architecture = $Architecture
  host = "$hostArch-windows"
  zip = (Split-Path $ZipPath -Leaf)
  zip_sha256 = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  process_started = $false
  window_handle = 0
  window_visible = $false
  window_rect = @()
  window_title = ''
  render_sample_ratio = 0.0
  render_colors = 0
  background_theme_consistent = $false
  background_brightness = 0.0
  screenshot = ''
  working_set_mb = 0
  private_bytes_mb = 0
  thread_count = 0
  handle_count = 0
  exited_early = $false
  exit_code = $null
  shutdown = 'force-kill'
  status = 'fail'
  notes = ''
}

# 统计偏离主色的采样比例，避免圆角的少数边缘像素让全黑首帧误判为成功。
function Get-RenderSample([System.Drawing.Bitmap]$Bitmap, [string]$ExpectedTheme = 'any') {
  $step = 7
  $total = 0
  $largest = 0
  $colors = @{}
  $dominant = ''
  for ($y = 0; $y -lt $Bitmap.Height; $y += $step) {
    for ($x = 0; $x -lt $Bitmap.Width; $x += $step) {
      $pixel = $Bitmap.GetPixel($x, $y)
      $total++
      $key = '{0}|{1}|{2}' -f $pixel.R, $pixel.G, $pixel.B
      $colors[$key] = 1 + $colors[$key]
      if ($colors[$key] -gt $largest) {
        $largest = $colors[$key]
        $dominant = $key
      }
    }
  }
  $ratio = if ($total -gt 0) { [math]::Round(1 - $largest / $total, 4) } else { 0.0 }
  $rgb = $dominant.Split('|')
  $brightness = [System.Drawing.Color]::FromArgb([int]$rgb[0], [int]$rgb[1], [int]$rgb[2]).GetBrightness()
  # 文字和导航已经出现仍不足以判定成功，背景必须与指定主题一致。
  $consistent = switch ($ExpectedTheme) {
    'light' { $brightness -ge 0.5 }
    'dark' { $brightness -le 0.5 }
    default { $true }
  }
  return [pscustomobject]@{
    Ratio = $ratio; Colors = $colors.Count
    ThemeConsistent = $consistent; Brightness = [math]::Round($brightness, 4)
  }
}

function Get-WindowCapture([IntPtr]$Handle, [int]$Width, [int]$Height) {
  # PrintWindow 只取应用自己的窗口，避免把 CI 桌面上的其它窗口写入证据。
  $bitmap = New-Object System.Drawing.Bitmap($Width, $Height)
  $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
  try {
    $hdc = $graphics.GetHdc()
    try {
      $captured = [ZclipWin32Probe]::PrintWindow($Handle, $hdc, 2)
    } finally {
      $graphics.ReleaseHdc($hdc)
    }
  } finally {
    $graphics.Dispose()
  }
  if (-not $captured) {
    $bitmap.Dispose()
    return $null
  }
  return [pscustomobject]@{
    Bitmap = $bitmap
    Sample = Get-RenderSample -Bitmap $bitmap -ExpectedTheme $ExpectedTheme
  }
}

$process = $null
try {
  $process = Start-Process -FilePath $exe -WorkingDirectory $root -PassThru
  $result.process_started = $true
  $deadline = (Get-Date).AddSeconds($WaitSeconds)
  while ((Get-Date) -lt $deadline) {
    $process.Refresh()
    if ($process.HasExited) {
      $result.exited_early = $true
      $result.exit_code = $process.ExitCode
      break
    }
    if ($process.MainWindowHandle -ne [IntPtr]::Zero) { break }
    Start-Sleep -Milliseconds 500
  }
  $handle = $process.MainWindowHandle
  $result.window_handle = [int64]$handle
  if (-not $process.HasExited) { $result.window_title = $process.MainWindowTitle }
  $result.window_visible = [bool]($handle -ne [IntPtr]::Zero -and
    [ZclipWin32Probe]::IsWindowVisible($handle))
  # 首帧可能只含启动进度，留出服务初始化和业务页面绘制时间后再采样。
  if ($result.window_visible) { Start-Sleep -Seconds 3 }

  $captured = $false
  if ($handle -ne [IntPtr]::Zero -and -not $process.HasExited) {
    $rect = New-Object ZclipWin32Probe+Rect
    if ([ZclipWin32Probe]::GetWindowRect($handle, [ref]$rect)) {
      $result.window_rect = @($rect.Left, $rect.Top, $rect.Right, $rect.Bottom)
    }
    # 首帧可能仍未绘制，重试采样直到窗口出现非纯色内容，最长 12 秒。
    $captureDeadline = (Get-Date).AddSeconds(12)
    do {
      $process.Refresh()
      if ($process.HasExited) { break }
      $rect = New-Object ZclipWin32Probe+Rect
      if (-not [ZclipWin32Probe]::GetWindowRect($handle, [ref]$rect)) { break }
      $width = $rect.Right - $rect.Left
      $height = $rect.Bottom - $rect.Top
      $result.window_rect = @($rect.Left, $rect.Top, $rect.Right, $rect.Bottom)
      if ($width -lt 8 -or $height -lt 8) { break }
      $capture = Get-WindowCapture -Handle $handle -Width $width -Height $height
      if ($null -eq $capture) { break }
      $captured = $true
      $result.render_sample_ratio = $capture.Sample.Ratio
      $result.render_colors = $capture.Sample.Colors
      $result.background_theme_consistent = $capture.Sample.ThemeConsistent
      $result.background_brightness = $capture.Sample.Brightness
      # 每轮覆盖同名截图，证据里始终保留最后一次采集到的画面，空白帧同样留证。
      $shotPath = Join-Path $outDir "smoke-$Architecture.png"
      $capture.Bitmap.Save($shotPath, [System.Drawing.Imaging.ImageFormat]::Png)
      $result.screenshot = (Split-Path $shotPath -Leaf)
      $capture.Bitmap.Dispose()
      if ($result.render_sample_ratio -ge 0.01 -and $result.background_theme_consistent) { break }
      Start-Sleep -Milliseconds 1000
    } while ((Get-Date) -lt $captureDeadline)
  }
  if (-not $process.HasExited) {
    $result.working_set_mb = [math]::Round($process.WorkingSet64 / 1MB, 1)
    $result.private_bytes_mb = [math]::Round($process.PrivateMemorySize64 / 1MB, 1)
    $result.thread_count = $process.Threads.Count
    $result.handle_count = $process.HandleCount
  }
  if ($result.render_sample_ratio -lt 0.01) {
    $result.notes += '窗口未渲染出非纯色内容，判定为空白。'
  }
  if (-not $result.background_theme_consistent) {
    $result.notes += '页面背景与指定主题不一致，可能存在透明区域黑底或主题合成错误。'
  }
  $result.status = if ($captured -and $result.window_visible -and
    $result.render_sample_ratio -ge 0.01 -and $result.background_theme_consistent) { 'pass' } else { 'fail' }
  if ($result.exited_early) { $result.notes += "进程提前退出，退出码 $($result.exit_code)；" }
} catch {
  $result.notes += "异常：$($_.Exception.Message)"
  throw
} finally {
  if ($null -ne $process) {
    if (-not $process.HasExited) {
      Stop-Process -Id $process.Id -Force
      Start-Sleep -Milliseconds 800
    }
    $process.Dispose()
  }
  $result | ConvertTo-Json -Depth 5 |
    Set-Content -Path (Join-Path $outDir "smoke-$Architecture.json") -Encoding UTF8
  Write-Host ("smoke status={0} window={1} visible={2} ratio={3} colors={4} shot={5}" -f
    $result.status, ($result.window_rect.Count -eq 4), $result.window_visible,
    $result.render_sample_ratio, $result.render_colors, $result.screenshot)
  Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
}
if ($result.status -ne 'pass') { exit 1 }
