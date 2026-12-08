<#
  Start VeriHarden locally: API (port 8000), scan worker, and frontend (port 3000),
  each in its own window. Run scripts\dev-setup.ps1 once first.

  powershell -ExecutionPolicy Bypass -File .\scripts\dev.ps1
#>

$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Root ".venv\Scripts\python.exe"
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"

if (-not (Test-Path $Python)) {
    Write-Host "Run scripts\dev-setup.ps1 first." -ForegroundColor Yellow
    exit 1
}

Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Backend'; `$host.UI.RawUI.WindowTitle='VeriHarden API'; & '$Python' manage.py migrate --noinput; & '$Python' manage.py runserver 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Backend'; `$host.UI.RawUI.WindowTitle='VeriHarden worker'; & '$Python' manage.py run_worker"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$Frontend'; `$host.UI.RawUI.WindowTitle='VeriHarden web'; npm.cmd run dev"

Write-Host "Starting... the site opens at http://localhost:3000 in a few seconds."
Write-Host "Emails (verification and password reset links) are printed in the 'VeriHarden API' window."
Start-Sleep -Seconds 10
Start-Process "http://localhost:3000"
