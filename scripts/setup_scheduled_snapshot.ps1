# Weekly read-only snapshot via Task Scheduler. Never deletes anything (only old snapshots).
# Writes snapshots\snapshot-YYYYmmdd-HHmmss.json (keeps the newest 12) and refreshes
# snapshots\weekly.json as the latest copy. Prefers the packaged exe when present.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\setup_scheduled_snapshot.ps1 [-WhatIf]
param([switch]$WhatIf)
$TaskName = "StorageHelper Weekly Snapshot"
$Root = Split-Path $PSScriptRoot -Parent
$Exe = Join-Path $Root "dist\StorageHelper.exe"
$SnapshotArgs = "scan --snapshot-dir snapshots --keep 12"
if (Test-Path $Exe) {
  $Action = New-ScheduledTaskAction -Execute $Exe -Argument $SnapshotArgs -WorkingDirectory $Root
  $CmdDesc = "dist\StorageHelper.exe $SnapshotArgs"
} else {
  $Action = New-ScheduledTaskAction -Execute "python" -Argument "-m storage_helper $SnapshotArgs" -WorkingDirectory $Root
  $CmdDesc = "python -m storage_helper $SnapshotArgs"
}
$Trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 9am
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
if ($WhatIf) {
  Write-Host "[dry-run] Would register task '$TaskName': weekly Sunday 9am -> $CmdDesc"
  Write-Host "[dry-run] Each run adds a timestamped snapshot, keeps the newest 12, and refreshes weekly.json."
  exit 0
}
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "Registered '$TaskName'."
Write-Host "Compare with: python -m storage_helper diff snapshots\weekly.json snapshots\snapshot-<newer>.json"
