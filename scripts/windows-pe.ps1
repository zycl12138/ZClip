# Windows PE 头与导入表解析，供构建、校验和本地单元测试共用。
# 抽出来的原因：这些检查原先内联在 build-windows.ps1，只能在 Windows CI 上执行，
# 一旦语法或绑定出错就要再等一轮几十分钟的构建。

$script:ZclipPeDebugRuntimePatterns = @(
  'vcruntime140d.dll',
  'vcruntime140_1d.dll',
  'msvcp140d*.dll',
  'concrt140d.dll',
  'ucrtbased.dll',
  'msvcrtd.dll'
)

function Get-PeHeaders {
  param([Parameter(Mandatory)][string]$Path)

  $bytes = [System.IO.File]::ReadAllBytes($Path)
  $reader = New-Object System.IO.BinaryReader([System.IO.MemoryStream]::new($bytes))
  try {
    $stream = $reader.BaseStream
    $stream.Position = 0
    if ($reader.ReadUInt16() -ne 0x5A4D) { throw "不是 DOS/MZ 镜像：$Path" }
    $stream.Position = 0x3C
    $peOffset = $reader.ReadInt32()
    $stream.Position = $peOffset
    if ($reader.ReadUInt32() -ne 0x00004550) { throw "不是有效 PE 文件：$Path" }
    $machine = $reader.ReadUInt16()
    $sectionCount = $reader.ReadUInt16()
    $stream.Position = $peOffset + 20
    $sizeOfOptionalHeader = $reader.ReadUInt16()
    $optionalOffset = $peOffset + 24
    $stream.Position = $optionalOffset
    $optionalMagic = $reader.ReadUInt16()
    $dataDirectoryOffset = $optionalOffset + $(if ($optionalMagic -eq 0x20B) { 112 } else { 96 })
    $stream.Position = $dataDirectoryOffset + 8
    $importRva = $reader.ReadUInt32()
    $importSize = $reader.ReadUInt32()
    $sectionStart = $optionalOffset + $sizeOfOptionalHeader
    $sections = @()
    for ($i = 0; $i -lt $sectionCount; $i++) {
      $stream.Position = $sectionStart + $i * 40 + 8
      $virtualSize = $reader.ReadUInt32()
      $virtualAddress = $reader.ReadUInt32()
      $sizeOfRawData = $reader.ReadUInt32()
      $pointerToRawData = $reader.ReadUInt32()
      $sections += [pscustomobject]@{
        VirtualAddress = $virtualAddress
        VirtualSize = $virtualSize
        SizeOfRawData = $sizeOfRawData
        PointerToRawData = $pointerToRawData
      }
    }
    return [pscustomobject]@{
      Machine = $machine
      ImportRva = $importRva
      ImportSize = $importSize
      Sections = $sections
      Bytes = $bytes
    }
  } finally {
    $reader.Dispose()
  }
}

function ConvertTo-PeFileOffset {
  param([Parameter(Mandatory)]$Headers, [uint32]$Rva)
  foreach ($section in $Headers.Sections) {
    $span = [math]::Max($section.VirtualSize, $section.SizeOfRawData)
    if ($Rva -ge $section.VirtualAddress -and $Rva -lt ($section.VirtualAddress + $span)) {
      return $section.PointerToRawData + ($Rva - $section.VirtualAddress)
    }
  }
  throw "RVA 0x$($Rva.ToString('X8')) 不在任何节区内。"
}

function Read-PeAnsiString {
  param([Parameter(Mandatory)]$Headers, [uint32]$Rva)
  $offset = ConvertTo-PeFileOffset -Headers $Headers -Rva $Rva
  $bytes = $Headers.Bytes
  $builder = New-Object System.Text.StringBuilder
  while ($offset -lt $bytes.Length -and $bytes[$offset] -ne 0) {
    [void]$builder.Append([char]$bytes[$offset])
    $offset++
  }
  return $builder.ToString()
}

function Get-PeMachine {
  param([Parameter(Mandatory)][string]$Path)
  return (Get-PeHeaders -Path $Path).Machine
}

function Get-PeImportName {
  param([Parameter(Mandatory)][string]$Path)
  $headers = Get-PeHeaders -Path $Path
  if ($headers.ImportRva -eq 0) { return @() }
  $names = New-Object System.Collections.Generic.List[string]
  $offset = ConvertTo-PeFileOffset -Headers $headers -Rva $headers.ImportRva
  for ($entry = 0; $entry -lt 2048; $entry++) {
    $base = $offset + $entry * 20
    $originalFirstThunk = [BitConverter]::ToUInt32($headers.Bytes, $base)
    $nameRva = [BitConverter]::ToUInt32($headers.Bytes, $base + 12)
    $firstThunk = [BitConverter]::ToUInt32($headers.Bytes, $base + 16)
    if ($originalFirstThunk -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) { break }
    if ($nameRva -ne 0) { $names.Add((Read-PeAnsiString -Headers $headers -Rva $nameRva)) }
  }
  return $names.ToArray()
}

function Test-PeDebugRuntimeName {
  param([string[]]$Names)
  if (-not $Names) { return @() }
  $found = New-Object System.Collections.Generic.List[string]
  foreach ($name in $Names) {
    foreach ($pattern in $script:ZclipPeDebugRuntimePatterns) {
      if ($name -like $pattern) { $found.Add($name); break }
    }
  }
  return $found.ToArray()
}

function Assert-PeArchitecture {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][int]$Expected
  )
  $machine = Get-PeMachine -Path $Path
  if ($machine -ne $Expected) {
    throw ("PE 架构不匹配：{0} 期望 0x{1:X4}，实际 0x{2:X4}" -f
      (Split-Path $Path -Leaf), $Expected, $machine)
  }
}

function Assert-NoDebugRuntime {
  param([Parameter(Mandatory)][string]$Path)
  $offenders = Test-PeDebugRuntimeName -Names (Get-PeImportName -Path $Path)
  if ($offenders.Count -gt 0) {
    throw ("{0} 导入了调试运行库：{1}；Release 候选包不能混入 MSVCRTD/ucrtbased。" -f
      (Split-Path $Path -Leaf), ($offenders -join ', '))
  }
}
