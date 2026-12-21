# Instala o PC Sentinel em %LOCALAPPDATA%\Programs\PCSentinel, preserva os dados existentes (data\) na
# primeira instalacao, cria atalhos (Desktop + Menu Iniciar) com o icone e gera SHA256SUMS.txt.
# Uso: powershell -ExecutionPolicy Bypass -File scripts\install.ps1
#      powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Exe "D:\Build\pc-sentinel.exe"
param([string]$Exe = "")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Exe) {
    $candidates = @(
        (Join-Path $root "pc-sentinel.exe"),
        (Join-Path $root "target\release\pc-sentinel.exe")
    )
    $cand = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($cand) {
        $Exe = $cand
    } else {
        throw "Compile primeiro com 'cargo build --release' ou extraia o pacote beta - nao encontrei pc-sentinel.exe"
    }
}
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$dest = Join-Path $env:LOCALAPPDATA "Programs\PCSentinel"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$targetExe = Join-Path $dest "pc-sentinel.exe"

# Preserva dados (config, historico, backups) da instalacao anterior; se nao houver destino, migra data\ do repo.
$srcData = Join-Path $root "data"
$dstData = Join-Path $dest "data"
if ((Test-Path -LiteralPath $srcData) -and -not (Test-Path -LiteralPath $dstData)) {
    try {
        Copy-Item -LiteralPath $srcData -Destination $dstData -Recurse -Force
        Write-Output "Dados existentes copiados para $dstData"
    } catch {
        Write-Warning "Nao foi possivel copiar data\ antigo: $($_.Exception.Message)"
    }
}

if ($Exe -ne $targetExe) {
    try {
        Copy-Item -LiteralPath $Exe -Destination $targetExe -Force
    } catch {
        throw "Nao foi possivel atualizar $targetExe (feche o PC Sentinel antes de instalar): $($_.Exception.Message)"
    }
}
$iconSrc = Join-Path $root "assets\logo.ico"
$iconDst = Join-Path $dest "logo.ico"
if (Test-Path -LiteralPath $iconSrc) {
    Copy-Item -LiteralPath $iconSrc -Destination $iconDst -Force
}

# Checksums SHA-256 do executavel e do icone instalados.
$lines = @()
$exeHash = (Get-FileHash -LiteralPath $targetExe -Algorithm SHA256).Hash.ToLower()
$lines += "$exeHash  pc-sentinel.exe"
if (Test-Path -LiteralPath $iconDst) {
    $icoHash = (Get-FileHash -LiteralPath $iconDst -Algorithm SHA256).Hash.ToLower()
    $lines += "$icoHash  logo.ico"
}
Set-Content -LiteralPath (Join-Path $dest "SHA256SUMS.txt") -Value $lines -Encoding ASCII

# Atalhos com o icone do app.
$ws = New-Object -ComObject WScript.Shell
$desc = "PC Sentinel - cockpit local pt-BR (TronScript, Windows, booster, jogos, atualizacoes)"
$desktop = [Environment]::GetFolderPath("Desktop")
$links = @((Join-Path $desktop "PC Sentinel.lnk"))
$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
if (Test-Path -LiteralPath $startMenu) {
    $links += (Join-Path $startMenu "PC Sentinel.lnk")
}
foreach ($lnk in $links) {
    $sc = $ws.CreateShortcut($lnk)
    $sc.TargetPath = $targetExe
    $sc.WorkingDirectory = $dest
    if (Test-Path -LiteralPath $iconDst) { $sc.IconLocation = "$iconDst,0" } else { $sc.IconLocation = "$targetExe,0" }
    $sc.Description = $desc
    $sc.Save()
}
Write-Output "Instalado em: $dest"
Write-Output "Atalho: $desktop\PC Sentinel.lnk"
Write-Output "SHA256SUMS: $(Join-Path $dest 'SHA256SUMS.txt')"
Write-Output "SHA-256: $exeHash  pc-sentinel.exe"
