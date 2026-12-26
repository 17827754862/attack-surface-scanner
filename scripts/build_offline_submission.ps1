param(
    [string]$SevenZip = "C:\Program Files\7-Zip\7z.exe",
    [switch]$KeepStaging
)

$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$packagesRoot = Join-Path (Split-Path $projectRoot -Parent) "packages"
$sourceBuilder = Join-Path $PSScriptRoot "build_source_submission.py"
$sourceZip = Join-Path $packagesRoot "传智杯-攻击面扫描系统-完整源代码.zip"
$sourceStaging = Join-Path $packagesRoot "source-staging"
$offlineStaging = Join-Path $packagesRoot "offline-staging"
$offlineOutput = Join-Path $packagesRoot "传智杯-攻击面扫描系统-完整离线运行包.7z"
$offlineTemporary = "$offlineOutput.tmp"

function Remove-PackageTree {
    param([string]$Path)
    $resolved = [IO.Path]::GetFullPath($Path)
    $allowedRoot = [IO.Path]::GetFullPath($packagesRoot).TrimEnd("\") + "\"
    if (-not $resolved.StartsWith($allowedRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove a path outside packages: $resolved"
    }
    if (Test-Path -LiteralPath $resolved) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}

if (-not (Test-Path -LiteralPath $SevenZip)) {
    throw "7-Zip was not found at $SevenZip"
}
if (-not (Test-Path -LiteralPath (Join-Path $projectRoot "offline-bundle"))) {
    throw "offline-bundle is missing from the project root"
}

New-Item -ItemType Directory -Path $packagesRoot -Force | Out-Null
& python $sourceBuilder --keep-staging
if ($LASTEXITCODE -ne 0) {
    throw "Source submission build failed"
}

$offlineProject = Join-Path $offlineStaging "attack-surface-scanner"
Remove-PackageTree $offlineStaging
New-Item -ItemType Directory -Path $offlineStaging -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $sourceStaging "attack-surface-scanner") `
    -Destination $offlineProject -Recurse
Copy-Item -LiteralPath (Join-Path $projectRoot "offline-bundle") `
    -Destination (Join-Path $offlineProject "offline-bundle") -Recurse
Copy-Item -LiteralPath (Join-Path $projectRoot "提交说明.md") `
    -Destination (Join-Path $offlineStaging "提交说明.md")

$startHere = @"
传智杯攻击面扫描系统完整离线运行包

1. 解压本 7z 文件。
2. 打开 PowerShell，进入 attack-surface-scanner 目录。
3. 执行：
   .\scripts\load_offline_bundle.ps1 -BundleDir offline-bundle
4. 浏览器访问：
   http://127.0.0.1:3000
5. 默认扫描器账号：admin / admin
6. 默认 DVWA 账号：admin / password

详细说明见 提交说明.md 和 attack-surface-scanner/docs/competition/OFFLINE_RUNTIME_GUIDE.md。
"@
Set-Content -LiteralPath (Join-Path $offlineStaging "START_HERE.txt") `
    -Value $startHere -Encoding utf8NoBOM

if (Test-Path -LiteralPath $offlineTemporary) {
    Remove-Item -LiteralPath $offlineTemporary -Force
}
Push-Location $offlineStaging
try {
    & $SevenZip a -t7z -mx=9 -mmt=on $offlineTemporary `
        "START_HERE.txt" "提交说明.md" "attack-surface-scanner"
    if ($LASTEXITCODE -ne 0) {
        throw "7-Zip archive creation failed"
    }
}
finally {
    Pop-Location
}

& $SevenZip t $offlineTemporary | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "7-Zip archive validation failed"
}

Move-Item -LiteralPath $offlineTemporary -Destination $offlineOutput -Force
$sourceHash = (Get-FileHash -LiteralPath $sourceZip -Algorithm SHA256).Hash.ToLowerInvariant()
$offlineHash = (Get-FileHash -LiteralPath $offlineOutput -Algorithm SHA256).Hash.ToLowerInvariant()
$checksums = @(
    "$sourceHash  传智杯-攻击面扫描系统-完整源代码.zip",
    "$offlineHash  传智杯-攻击面扫描系统-完整离线运行包.7z"
)
Set-Content -LiteralPath (Join-Path $packagesRoot "SHA256SUMS.txt") `
    -Value $checksums -Encoding utf8NoBOM
Copy-Item -LiteralPath (Join-Path $projectRoot "提交说明.md") `
    -Destination (Join-Path $packagesRoot "提交说明.md") -Force

if (-not $KeepStaging) {
    Remove-PackageTree $offlineStaging
    Remove-PackageTree $sourceStaging
}

Write-Host "Source archive: $sourceZip"
Write-Host "Offline archive: $offlineOutput"
Write-Host "SHA256:"
$checksums | ForEach-Object { Write-Host $_ }
