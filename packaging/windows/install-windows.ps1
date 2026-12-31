param(
    [switch]$DryRun,
    [string]$InstallDir = "$env:ProgramFiles\AI-Snitch"
)

$ErrorActionPreference = "Stop"
$DaemonExe = Join-Path $InstallDir "ai-snitchd.exe"
$DesktopExe = Join-Path $InstallDir "ai-snitch-desktop.exe"

if ($DryRun) {
    Write-Host "[dry-run] New-Item -ItemType Directory -Force -Path $InstallDir"
    Write-Host "[dry-run] sc.exe create AISnitchDaemon binPath= `"$DaemonExe`" start= auto"
    Write-Host "[dry-run] sc.exe start AISnitchDaemon"
    Write-Host "[dry-run] reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AISnitch /t REG_SZ /d `"$DesktopExe`" /f"
    exit 0
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
sc.exe create AISnitchDaemon binPath= "`"$DaemonExe`"" start= auto
sc.exe start AISnitchDaemon
reg.exe add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v AISnitch /t REG_SZ /d "`"$DesktopExe`"" /f
Write-Host "AI-Snitch Windows 11 installation complete."
