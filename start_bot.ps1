# start_bot.ps1 - jalankan ReconKit Bot dengan konfigurasi dari file .env
#
# Pemakaian:
#   .\start_bot.ps1
#   .\start_bot.ps1 -EnvFile .env.lab
#
# File .env TIDAK ikut di-commit (sudah ada di .gitignore).

[CmdletBinding()]
param(
    [string]$EnvFile = ".env"
)

$ErrorActionPreference = "Stop"

# Pindah ke folder tempat script ini berada, supaya `python -m reconkit.bot`
# selalu menemukan package-nya.
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Import-DotEnv {
    param([string]$Path)

    $loaded = 0
    $lines = Get-Content -Path $Path -Encoding UTF8

    foreach ($raw in $lines) {
        $line = $raw.Trim()
        if (-not $line) { continue }
        if ($line.StartsWith("#")) { continue }

        # dukung format "export KEY=VALUE" (kebiasaan Linux)
        $line = $line -replace '^export\s+', ''

        $index = $line.IndexOf("=")
        if ($index -lt 1) { continue }

        $key = $line.Substring(0, $index).Trim()
        $value = $line.Substring($index + 1).Trim()
        if ($key -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { continue }

        # buang kutip pembungkus kalau ada
        if ($value.Length -ge 2) {
            $first = $value.Substring(0, 1)
            $last = $value.Substring($value.Length - 1, 1)
            if (($first -eq '"' -and $last -eq '"') -or ($first -eq "'" -and $last -eq "'")) {
                $value = $value.Substring(1, $value.Length - 2)
            }
        }

        [Environment]::SetEnvironmentVariable($key, $value, "Process")
        $loaded++
    }

    return $loaded
}

Write-Host ""
Write-Host " ReconKit Bot" -ForegroundColor Cyan
Write-Host " ============" -ForegroundColor Cyan

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "[error] Python tidak ditemukan di PATH." -ForegroundColor Red
    Write-Host "        Install Python 3.9+ lalu centang 'Add python.exe to PATH'."
    exit 1
}

if (-not (Test-Path $EnvFile)) {
    Write-Host "[error] File '$EnvFile' tidak ditemukan." -ForegroundColor Red
    Write-Host ""
    Write-Host "Buat file .env dulu:"
    Write-Host "  1. salin .env.example menjadi .env"
    Write-Host "  2. isi TELEGRAM_BOT_TOKEN, TELEGRAM_ALLOWED_USERS, TELEGRAM_ADMIN_IDS"
    Write-Host ""
    Write-Host "PowerShell:  Copy-Item .env.example .env"
    Write-Host "             notepad .env"
    exit 1
}

$count = Import-DotEnv -Path $EnvFile
Write-Host " Konfigurasi : $EnvFile ($count variabel)" -ForegroundColor DarkGray

if (-not $env:TELEGRAM_BOT_TOKEN) {
    Write-Host "[error] TELEGRAM_BOT_TOKEN kosong di $EnvFile." -ForegroundColor Red
    Write-Host "        Ambil token dari @BotFather (/newbot)."
    exit 1
}

if (-not $env:TELEGRAM_ALLOWED_USERS) {
    Write-Host "[error] TELEGRAM_ALLOWED_USERS kosong di $EnvFile." -ForegroundColor Red
    Write-Host "        Bot sengaja privat: isi minimal ID Telegram kamu."
    exit 1
}

Write-Host " Menjalankan bot... (Ctrl+C untuk berhenti)" -ForegroundColor Green
Write-Host ""

python -m reconkit.bot
exit $LASTEXITCODE
