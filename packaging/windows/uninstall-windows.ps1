param([switch]$DryRun)
$ErrorActionPreference = "Stop"

$UserInstallDir = Join-Path $env:LOCALAPPDATA "Programs\AI-Snitch"
$ShortcutPath = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\AI-Snitch.lnk"

if ($DryRun) {
    Write-Host "[dry-run] sc.exe stop AISnitchDaemon"
    Write-Host "[dry-run] sc.exe delete AISnitchDaemon"
    Write-Host "[dry-run] reg.exe delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AISnitch /f"
    Write-Host "[dry-run] reg.exe delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AISnitchDaemon /f"
    exit 0
}

sc.exe stop AISnitchDaemon 2>$null
sc.exe delete AISnitchDaemon 2>$null
reg.exe delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v AISnitch /f 2>$null
reg.exe delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v AISnitchDaemon /f 2>$null
reg.exe delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v OllamaAdvisor /f 2>$null
if (Test-Path $ShortcutPath) {
    Remove-Item -Force $ShortcutPath
}
if (Test-Path $UserInstallDir) {
    Remove-Item -Recurse -Force $UserInstallDir -ErrorAction SilentlyContinue
}
Write-Host "AI-Snitch Windows 11 uninstall complete."
