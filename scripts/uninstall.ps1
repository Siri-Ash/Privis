# Run PowerShell as Administrator.
$ErrorActionPreference = "Stop"
Stop-ScheduledTask -TaskName "PRIVIS Local Collector" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "PRIVIS Local Collector" -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "Startup task removed. Configuration, queue and encrypted local archives were preserved."
