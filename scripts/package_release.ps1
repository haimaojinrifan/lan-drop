param(
    [string]$Version = "v1.0.0"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root "build\landrop.exe"

if (-not (Test-Path $Exe)) {
    throw "未找到 $Exe，请先执行 cmake --build build 构建 Release 版本。"
}

$DistDir = Join-Path $Root "dist"
$StageDir = Join-Path $DistDir "LAN-Drop-$Version-win64"
$ZipPath = Join-Path $DistDir "LAN-Drop-$Version-win64.zip"

if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item $Exe (Join-Path $StageDir "landrop.exe")
Copy-Item (Join-Path $Root "scripts\启动局域网互传.bat") (Join-Path $StageDir "启动局域网互传.bat")
Copy-Item (Join-Path $Root "scripts\使用说明.txt") (Join-Path $StageDir "使用说明.txt")

Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal
Remove-Item -Recurse -Force $StageDir

$item = Get-Item $ZipPath
Write-Host "已生成发布压缩包: $($item.FullName) ($([Math]::Round($item.Length / 1MB, 2)) MB)"
