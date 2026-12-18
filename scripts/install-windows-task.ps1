<#
Registers a Windows Scheduled Task that runs upstream every N minutes.
Usage (from the project folder):
    powershell -ExecutionPolicy Bypass -File scripts\install-windows-task.ps1 -IntervalMinutes 60
Remove with:
    Unregister-ScheduledTask -TaskName upstream -Confirm:$false
#>
param(
    [int]$IntervalMinutes = 60,
    [string]$TaskName = "upstream"
)

$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "virtualenv not found at $python - create it first (see README)" }

$logDir = Join-Path $root "data"
New-Item -ItemType Directory -Force $logDir | Out-Null

# cmd wrapper so stdout/stderr land in a log file
$cmd = "/c `"`"$python`" -m upstream run >> `"$logDir\run.log`" 2>&1`""
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $cmd -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 15)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Description "Checks vendor security sources for new patches" -Force | Out-Null
Write-Host "Registered '$TaskName': every $IntervalMinutes minutes, log at $logDir\run.log"
