param(
    [switch]$DryRun,
    [switch]$UserScope,
    [string]$InstallDir = ""
)

$ErrorActionPreference = "Stop"

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
$UseUserScope = $UserScope -or (-not $IsAdmin)

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ($UseUserScope) {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\AI-Snitch"
    } else {
        $InstallDir = Join-Path $env:ProgramFiles "AI-Snitch"
    }
}

$DataDir = if ($UseUserScope) {
    Join-Path $env:LOCALAPPDATA "AI-Snitch"
} else {
    Join-Path $env:ProgramData "AI-Snitch"
}

$DaemonExe = Join-Path $InstallDir "ai-snitchd.exe"
$DesktopExe = Join-Path $InstallDir "ai-snitch-desktop.exe"
$RunnerExe = Join-Path $InstallDir "ai-snitch-run.exe"
$DbPath = Join-Path $DataDir "ai-snitch.db"
$VbsLauncher = Join-Path $InstallDir "start-ai-snitchd.vbs"

if ($DryRun) {
    Write-Host "[dry-run] New-Item -ItemType Directory -Force -Path $InstallDir"
    Write-Host "[dry-run] sc.exe create AISnitchDaemon binPath= `"$DaemonExe`" start= auto"
    Write-Host "[dry-run] sc.exe start AISnitchDaemon"
    Write-Host "[dry-run] reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AISnitch /t REG_SZ /d `"$DesktopExe`" /f"
    exit 0
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$ReleaseDir = Join-Path $RepoRoot "target\release"
$RequiredBins = @("ai-snitchd.exe", "ai-snitch-desktop.exe", "ai-snitch-run.exe")
foreach ($bin in $RequiredBins) {
    $src = Join-Path $ReleaseDir $bin
    if (-not (Test-Path $src)) {
        throw "Missing release binary: $src. Run 'cargo build --release --workspace' first."
    }
}

if (-not $UseUserScope) {
    $existingSvc = Get-Service -Name "AISnitchDaemon" -ErrorAction SilentlyContinue
    if ($existingSvc) {
        Stop-Service -Name "AISnitchDaemon" -Force -ErrorAction SilentlyContinue
        sc.exe delete AISnitchDaemon | Out-Null
        for ($i = 0; $i -lt 10; $i++) {
            Start-Sleep -Milliseconds 500
            if (-not (Get-Service -Name "AISnitchDaemon" -ErrorAction SilentlyContinue)) {
                break
            }
        }
    }
}

$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
if (Get-Process ai-snitch-desktop -ErrorAction SilentlyContinue) {
    taskkill /F /T /IM ai-snitch-desktop.exe 2>$null | Out-Null
}
if (Get-Process ai-snitchd -ErrorAction SilentlyContinue) {
    taskkill /F /T /IM ai-snitchd.exe 2>$null | Out-Null
}
$ErrorActionPreference = $prevEap
for ($i = 0; $i -lt 10; $i++) {
    Start-Sleep -Milliseconds 500
    if (-not (Get-Process ai-snitchd, ai-snitch-desktop -ErrorAction SilentlyContinue)) {
        break
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

foreach ($bin in $RequiredBins) {
    Copy-Item -Force -Path (Join-Path $ReleaseDir $bin) -Destination (Join-Path $InstallDir $bin)
}

$RunKeyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$ShortcutPath = Join-Path $StartMenuDir "AI-Snitch.lnk"

$OllamaExe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
if (Test-Path $OllamaExe) {
    $UserDataDir = Join-Path $env:LOCALAPPDATA "AI-Snitch"
    New-Item -ItemType Directory -Force -Path $UserDataDir | Out-Null
    $OllamaVbs = Join-Path $UserDataDir "start-ollama-advisor.vbs"
    $ollamaVbsContent = @"
Set WshShell = CreateObject("WScript.Shell")
Set ProcEnv = WshShell.Environment("PROCESS")
If ProcEnv("OLLAMA_HOST") = "" Then
    ProcEnv("OLLAMA_HOST") = "127.0.0.1:11434"
End If
Set Fso = CreateObject("Scripting.FileSystemObject")
If ProcEnv("OLLAMA_MODELS") = "" And Fso.FolderExists("C:\AI_Models\ollama") Then
    ProcEnv("OLLAMA_MODELS") = "C:\AI_Models\ollama"
End If
WshShell.Run """$OllamaExe"" serve", 0, False
"@
    Set-Content -Path $OllamaVbs -Value $ollamaVbsContent -Encoding ASCII
    Set-ItemProperty -Path $RunKeyPath -Name "OllamaAdvisor" -Value "wscript.exe //B //Nologo `"$OllamaVbs`""
}

if (-not $UseUserScope) {
    Remove-ItemProperty -Path $RunKeyPath -Name "AISnitchDaemon" -ErrorAction SilentlyContinue

    $binaryPath = "`"$DaemonExe`" --windows-service --db `"$DbPath`""
    New-Service -Name "AISnitchDaemon" `
        -BinaryPathName $binaryPath `
        -DisplayName "AI-Snitch Application Firewall Daemon" `
        -Description "Local-first AI application firewall and egress shield (Jesse In The Lab)" `
        -StartupType Automatic | Out-Null
    Start-Service -Name "AISnitchDaemon"
    $svc = Get-Service -Name "AISnitchDaemon"
    if ($svc.Status -ne "Running") {
        throw "AISnitchDaemon did not reach Running state (status: $($svc.Status))."
    }

    Set-ItemProperty -Path $RunKeyPath -Name "AISnitch" -Value "`"$DesktopExe`""

    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $DesktopExe
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Description = "AI-Snitch Local-First AI Application Firewall"
    $Shortcut.Save()

    Start-Process -FilePath "explorer.exe" -ArgumentList "`"$DesktopExe`""
    Write-Host "[OK] AISnitchDaemon Windows Service is RUNNING (Pipe: \\.\pipe\ai-snitch-daemon)."
} else {
    $vbsContent = @"
Set WshShell = CreateObject("WScript.Shell")
WshShell.Run """$DaemonExe"" --simulate --db ""$DbPath""", 0, False
"@
    Set-Content -Path $VbsLauncher -Value $vbsContent -Encoding ASCII
    Set-ItemProperty -Path $RunKeyPath -Name "AISnitchDaemon" -Value "wscript.exe //B //Nologo `"$VbsLauncher`""
    Set-ItemProperty -Path $RunKeyPath -Name "AISnitch" -Value "`"$DesktopExe`""

    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $DesktopExe
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Description = "AI-Snitch Local-First AI Application Firewall"
    $Shortcut.Save()

    Write-Host "AI-Snitch Windows 11 User-Scope installation complete ($InstallDir)."
    Write-Host "To upgrade to the privileged Windows Service later, run in an Administrator PowerShell:"
    Write-Host "  powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`""
}
