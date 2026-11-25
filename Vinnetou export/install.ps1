<#
.SYNOPSIS
    Installs Vinnetou Web Server & Control Plane on Windows.
.DESCRIPTION
    Copies vinnetou.exe, vinnetou.toml, schema, plugins, and static assets to the
    target directory, updates PATH, validates the configuration, and optionally
    installs the Local HTTPS Root CA or registers a Windows scheduled task/service.
#>
param(
    [string]$InstallDir = "",
    [switch]$TrustLocalCA,
    [switch]$RegisterStartupTask,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ($isAdmin) {
        $InstallDir = Join-Path $env:ProgramFiles "Vinnetou"
    } else {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Vinnetou"
    }
}

$pathScope = if ($isAdmin) { "Machine" } else { "User" }

if ($Uninstall) {
    Write-Host "Uninstalling Vinnetou from $InstallDir..." -ForegroundColor Yellow
    if (Get-ScheduledTask -TaskName "VinnetouServer" -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName "VinnetouServer" -Confirm:$false
    }
    $exe = Join-Path $InstallDir "vinnetou.exe"
    if (Test-Path $exe) {
        & $exe untrust -c (Join-Path $InstallDir "vinnetou.toml") | Out-Null
    }
    $curPath = [Environment]::GetEnvironmentVariable("Path", $pathScope)
    if ($curPath) {
        $cleaned = ($curPath -split ';' | Where-Object { $_ -and $_ -ne $InstallDir }) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $cleaned, $pathScope)
    }
    if (Test-Path $InstallDir) {
        Remove-Item -Recurse -Force $InstallDir
    }
    Write-Host "Vinnetou uninstalled cleanly." -ForegroundColor Green
    exit 0
}

$sourceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$sourceExe = Join-Path $sourceRoot "vinnetou.exe"
if (-not (Test-Path $sourceExe)) {
    throw "vinnetou.exe not found in $sourceRoot"
}

Write-Host "Installing Vinnetou to $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "public") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "plugins") | Out-Null

Copy-Item $sourceExe (Join-Path $InstallDir "vinnetou.exe") -Force
Get-ChildItem $sourceRoot -Filter "*.dll" -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Item $_.FullName (Join-Path $InstallDir $_.Name) -Force
}

$dstToml = Join-Path $InstallDir "vinnetou.toml"
if (-not (Test-Path $dstToml)) {
    Copy-Item (Join-Path $sourceRoot "vinnetou.toml") $dstToml
}
if (Test-Path (Join-Path $sourceRoot "vinnetou.schema.json")) {
    Copy-Item (Join-Path $sourceRoot "vinnetou.schema.json") (Join-Path $InstallDir "vinnetou.schema.json") -Force
}
if (Test-Path (Join-Path $sourceRoot "public\index.html")) {
    $dstIndex = Join-Path $InstallDir "public\index.html"
    if (-not (Test-Path $dstIndex)) {
        Copy-Item (Join-Path $sourceRoot "public\index.html") $dstIndex
    }
}
Get-ChildItem (Join-Path $sourceRoot "plugins") -ErrorAction SilentlyContinue | ForEach-Object {
    Copy-Item $_.FullName (Join-Path $InstallDir "plugins\$($_.Name)") -Force
}

$existingPath = [Environment]::GetEnvironmentVariable("Path", $pathScope)
if ($existingPath -notlike "*$InstallDir*") {
    $newPath = if ($existingPath) { "$InstallDir;$existingPath" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, $pathScope)
    $env:PATH = "$InstallDir;$env:PATH"
    Write-Host "Added $InstallDir to $pathScope PATH." -ForegroundColor Green
}

Push-Location $InstallDir
try {
    & (Join-Path $InstallDir "vinnetou.exe") check -c $dstToml
    if ($TrustLocalCA) {
        & (Join-Path $InstallDir "vinnetou.exe") trust -c $dstToml
    }
} finally {
    Pop-Location
}

if ($RegisterStartupTask) {
    $action = New-ScheduledTaskAction -Execute (Join-Path $InstallDir "vinnetou.exe") `
        -Argument "start -c `"$dstToml`"" -WorkingDirectory $InstallDir
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName "VinnetouServer" -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    Write-Host "Registered Windows Scheduled Task 'VinnetouServer'." -ForegroundColor Green
}

Write-Host ""
Write-Host "Vinnetou installation complete." -ForegroundColor Green
Write-Host "  Binary:        $InstallDir\vinnetou.exe"
Write-Host "  Config:        $dstToml"
Write-Host "  Start server:  vinnetou start -c `"$dstToml`""
Write-Host "  Control Plane: http://127.0.0.1:9090"
