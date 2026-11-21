# Run PowerShell as Administrator from the extracted release directory.
$ErrorActionPreference = "Stop"
if (-not (Get-Command py -ErrorAction SilentlyContinue)) {
  throw "Python Launcher (py) with Python 3.10+ is required. Install Python and rerun this installer."
}
$pythonVersion = & py -3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
$parts = $pythonVersion.Split('.')
if ([int]$parts[0] -lt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -lt 10)) {
  throw "Python 3.10 or newer is required. Found $pythonVersion."
}
$root = Join-Path $env:ProgramData "PRIVIS\Collector"
New-Item -ItemType Directory -Force -Path $root | Out-Null
py -3 -m venv (Join-Path $root "venv")
$venvPython = Join-Path $root "venv\Scripts\python.exe"
$wheel = Join-Path $PSScriptRoot "..\dist\privis_collector-3.0.0-py3-none-any.whl"
if (Test-Path $wheel) {
  if ($env:PRIVIS_WHEELHOUSE) {
    & $venvPython -m pip install --no-index --find-links $env:PRIVIS_WHEELHOUSE $wheel
  } else {
    & $venvPython -m pip install $wheel
  }
} elseif ($env:PRIVIS_WHEELHOUSE) {
  & $venvPython -m pip install --no-index --find-links $env:PRIVIS_WHEELHOUSE pip setuptools wheel
  & $venvPython -m pip install --no-index --find-links $env:PRIVIS_WHEELHOUSE --no-build-isolation .
} else {
  & $venvPython -m pip install --upgrade pip setuptools wheel
  & $venvPython -m pip install --no-build-isolation .
}
& (Join-Path $root "venv\Scripts\privis-collector.exe") init
& (Join-Path $root "venv\Scripts\privis-collector.exe") doctor
$action = New-ScheduledTaskAction -Execute $venvPython -Argument "-m privis_collector.cli run" -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName "PRIVIS Local Collector" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "PRIVIS Local Collector"
Write-Host "PRIVIS collector startup task installed and started."
Write-Host "Check status: Get-ScheduledTask -TaskName 'PRIVIS Local Collector' | Get-ScheduledTaskInfo"
