<#
  VeriHarden local setup and full test run (Windows PowerShell 5.1+).

  Run from anywhere:   powershell -ExecutionPolicy Bypass -File .\scripts\dev-setup.ps1

  It creates .venv with Python 3.12, installs everything, generates database
  migrations, runs every test suite, builds the frontend, and writes the full
  output to setup-output.log in the project folder.
#>

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
$Log = Join-Path $Root "setup-output.log"
$Python = Join-Path $Root ".venv\Scripts\python.exe"
$Results = New-Object System.Collections.Generic.List[object]

Set-Content -Path $Log -Value "VeriHarden setup log - $(Get-Date -Format s)" -Encoding UTF8

function Write-Log([string]$Text) {
    Add-Content -Path $Log -Value $Text -Encoding UTF8
    Write-Host $Text
}

function Invoke-Step([string]$Name, [string]$WorkDir, [scriptblock]$Command) {
    Write-Log ""
    Write-Log "===== $Name ====="
    Push-Location $WorkDir
    $global:LASTEXITCODE = 0
    try {
        & $Command 2>&1 | ForEach-Object {
            $line = "$_"
            Add-Content -Path $Log -Value $line -Encoding UTF8
            Write-Host $line
        }
        $code = $LASTEXITCODE
    }
    catch {
        Write-Log "ERROR: $_"
        $code = 1
    }
    finally {
        Pop-Location
    }
    $status = if ($code -eq 0) { "OK" } else { "FAILED (exit $code)" }
    Write-Log "----- $Name : $status"
    $Results.Add([pscustomobject]@{ Step = $Name; Result = $status })
    return ($code -eq 0)
}

Write-Log "Project folder: $Root"
Invoke-Step "Tool versions" $Root { git --version; py -3.12 --version; node --version; npm.cmd --version } | Out-Null

if (-not (Test-Path $Python)) {
    Invoke-Step "Create virtual environment (.venv)" $Root { py -3.12 -m venv .venv } | Out-Null
}

$installed = Invoke-Step "Install Python packages" $Root {
    & $Python -m pip install --upgrade pip --quiet
    & $Python -m pip install -e .\scanner -r .\backend\requirements-dev.txt
}

if ($installed) {
    Invoke-Step "Lint (ruff)" $Root { & $Python -m ruff check --config ruff.toml scanner backend } | Out-Null
    Invoke-Step "Scanner tests" (Join-Path $Root "scanner") { & $Python -m pytest -q } | Out-Null
    $migrations = Invoke-Step "Generate migrations" (Join-Path $Root "backend") { & $Python manage.py makemigrations accounts core audit domains scans --noinput }
    if ($migrations) {
        Invoke-Step "Django system check" (Join-Path $Root "backend") { & $Python manage.py check } | Out-Null
        Invoke-Step "Apply migrations (local SQLite)" (Join-Path $Root "backend") { & $Python manage.py migrate --noinput } | Out-Null
        Invoke-Step "Backend tests" (Join-Path $Root "backend") { & $Python -m pytest -q } | Out-Null
    }
}

$npmOk = Invoke-Step "Install frontend packages" (Join-Path $Root "frontend") { npm.cmd install --no-audit --no-fund }
if ($npmOk) {
    Invoke-Step "Build frontend (includes type checking)" (Join-Path $Root "frontend") { npm.cmd run build } | Out-Null
}

Write-Log ""
Write-Log "===== SUMMARY ====="
foreach ($r in $Results) { Write-Log ("{0,-45} {1}" -f $r.Step, $r.Result) }
Write-Log ""
Write-Log "Full log saved to: $Log"
