param([switch]$DryRun)
$ErrorActionPreference = "Stop"

if ($DryRun) {
    Write-Host "[dry-run] sc.exe stop AISnitchDaemon"
    Write-Host "[dry-run] sc.exe delete AISnitchDaemon"
    Write-Host "[dry-run] reg.exe delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AISnitch /f"
    exit 0
}

sc.exe stop AISnitchDaemon 2>$null
sc.exe delete AISnitchDaemon 2>$null
reg.exe delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v AISnitch /f 2>$null
Write-Host "AI-Snitch Windows 11 uninstall complete."
