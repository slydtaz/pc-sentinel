# Cria um atalho "PC Sentinel" na Area de Trabalho apontando para o executavel compilado.
# Uso: powershell -ExecutionPolicy Bypass -File scripts\install-shortcut.ps1
#      powershell -ExecutionPolicy Bypass -File scripts\install-shortcut.ps1 -Exe "D:\Apps\PC Sentinel\pc-sentinel.exe"
param([string]$Exe = "")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Exe) {
    $cand = Join-Path $root "target\release\pc-sentinel.exe"
    if (Test-Path -LiteralPath $cand) {
        $Exe = $cand
    } else {
        throw "Compile primeiro com 'cargo build --release' - nao encontrei $cand"
    }
}
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$icon = Join-Path $root "assets\logo.ico"
$desktop = [Environment]::GetFolderPath("Desktop")
$lnk = Join-Path $desktop "PC Sentinel.lnk"
$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($lnk)
$sc.TargetPath = $Exe
$sc.WorkingDirectory = Split-Path -Parent $Exe
if (Test-Path -LiteralPath $icon) { $sc.IconLocation = "$icon,0" } else { $sc.IconLocation = "$Exe,0" }
$sc.Description = "PC Sentinel - cockpit local pt-BR"
$sc.Save()
Write-Output "Atalho criado: $lnk -> $Exe"
