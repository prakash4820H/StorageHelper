# Weekly read-only snapshot via Task Scheduler. Never deletes anything.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\setup_scheduled_snapshot.ps1 [-WhatIf]
param([switch]$WhatIf)
$TaskName = "StorageHelper Weekly Snapshot"
$Action = New-ScheduledTaskAction -Execute "python" -Argument "-m storage_helper scan --snapshot snapshots\weekly.json" -WorkingDirectory $PSScriptRoot\..
$Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 9am
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
if ($WhatIf) {
  Write-Host "[dry-run] Would register task '$TaskName': weekly Sunday 9am -> python -m storage_helper scan --snapshot snapshots\weekly.json"
  Write-Host "[dry-run] Read-only: this task never deletes or moves anything."
  exit 0
}
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "Registered '$TaskName'. View results with: python -m storage_helper diff snapshots\weekly.json <newer snapshot>"
