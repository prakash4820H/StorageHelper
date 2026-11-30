# Weekly read-only snapshot via Task Scheduler. Never deletes anything.
# Prefers the packaged exe (dist\StorageHelper.exe) when present, else python -m.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\setup_scheduled_snapshot.ps1 [-WhatIf]
param([switch]$WhatIf)
$TaskName = "StorageHelper Weekly Snapshot"
$Root = Split-Path $PSScriptRoot -Parent
$Exe = Join-Path $Root "dist\StorageHelper.exe"
if (Test-Path $Exe) {
  $Action = New-ScheduledTaskAction -Execute $Exe -Argument "scan --snapshot snapshots\weekly.json" -WorkingDirectory $Root
  $CmdDesc = "dist\StorageHelper.exe scan --snapshot snapshots\weekly.json"
} else {
  $Action = New-ScheduledTaskAction -Execute "python" -Argument "-m storage_helper scan --snapshot snapshots\weekly.json" -WorkingDirectory $Root
  $CmdDesc = "python -m storage_helper scan --snapshot snapshots\weekly.json"
}
$Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 9am
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
if ($WhatIf) {
  Write-Host "[dry-run] Would register task '$TaskName': weekly Sunday 9am -> $CmdDesc"
  Write-Host "[dry-run] Read-only: this task never deletes or moves anything."
  exit 0
}
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "Registered '$TaskName'. View results with: python -m storage_helper diff snapshots\weekly.json <newer snapshot>"
