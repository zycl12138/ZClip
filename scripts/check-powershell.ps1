# 本地 PowerShell 脚本静态检查：解析错误 + 已知的参数绑定陷阱（例如 Test-Path x -and Test-Path y）。
[CmdletBinding()]
param(
  [string]$Path = ''
)

$ErrorActionPreference = 'Stop'
$target = if ($Path) { $Path } else { $PSScriptRoot }
$files = Get-ChildItem -Path $target -Filter '*.ps1' -Recurse -ErrorAction SilentlyContinue
if (-not $files) {
  Write-Host "未找到 PowerShell 脚本：$target"
  exit 0
}

$problems = New-Object System.Collections.Generic.List[string]
foreach ($file in $files) {
  $tokens = $null
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $file.FullName, [ref]$tokens, [ref]$errors)
  foreach ($parseError in $errors) {
    $problems.Add(('{0}:{1} 解析错误：{2}' -f $file.Name, $parseError.Extent.StartLineNumber, $parseError.Message))
  }
  if ($null -eq $ast) { continue }
  # PowerShell 会把 `命令 -and 命令` 里的 -and 当作命令参数绑定，只有加括号才是逻辑与。
  $ands = $ast.FindAll({
      param($node)
      $node -is [System.Management.Automation.Language.BinaryExpressionAst] -and
      $node.Operator -eq 'And'
    }, $true)
  foreach ($expression in $ands) {
    foreach ($side in @($expression.Left, $expression.Right)) {
      if ($side -is [System.Management.Automation.Language.CommandExpressionAst]) {
        $problems.Add(('{0}:{1} -{2} 一侧为未加括号的命令表达式：{3}' -f
            $file.Name, $expression.Extent.StartLineNumber, 'and', $side.Extent.Text.Trim()))
      }
    }
  }
  # `if ($x -ne 0) {}` 之前未初始化 $LASTEXITCODE 的常见遗漏由 CI 暴露，这里只保证可解析。
}

if ($problems.Count -gt 0) {
  $problems | ForEach-Object { Write-Host "FAIL $_" }
  Write-Host "PowerShell 静态检查失败：$($problems.Count) 个问题"
  exit 1
}
Write-Host "PowerShell 静态检查通过：$($files.Count) 个脚本"
