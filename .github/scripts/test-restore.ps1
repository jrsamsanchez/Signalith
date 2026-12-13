# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
# Wipe-and-restore test of a Windows install (the .msi, with the
# OpenSearch it sets up), with the commands of docs/backup.md: puts data
# in, takes a snapshot and a signalith backup, uninstalls Signalith and
# deletes its folders and OpenSearch's, installs again as on a new
# computer, restores, and checks that everything came back
# (restore-check.py). On a CI runner, as Administrator:
#   test-restore.ps1 -Msi signalith.msi
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = "Stop"
$exe = "$env:ProgramFiles\Signalith\signalith.exe"
$work = Join-Path $env:RUNNER_TEMP "restore-test"
$web = "https://localhost:9000"
$agents = "https://localhost:7779"
$check = Join-Path $PSScriptRoot "restore-check.py"
New-Item -ItemType Directory -Force $work | Out-Null

function Invoke-Msi([string]$Action, [string]$Log, [string[]]$Properties = @()) {
  $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList (@($Action, "`"$((Resolve-Path $Msi).Path)`"", "/qn", "/l*v", "`"$Log`"") + $Properties)
  if ($p.ExitCode -ne 0) {
    Get-Content $Log -Tail 80
    if (Test-Path "$env:windir\Temp\signalith-install.log") { Get-Content "$env:windir\Temp\signalith-install.log" }
    throw "msiexec $Action failed with exit code $($p.ExitCode)"
  }
}
function Wait-Ready {
  for ($i = 0; $i -lt 120; $i++) {
    try {
      $r = Invoke-RestMethod "$web/readyz" -SkipCertificateCheck
      if ($r.ready) { return }
    } catch { }
    Start-Sleep 3
  }
  Get-Content "$env:ProgramData\Signalith\signalith.log" -Tail 60 -ErrorAction SilentlyContinue
  throw "Signalith is not ready"
}
# Runs signalith with the arguments, and fails when it does.
function Invoke-Signalith {
  & $exe @args
  if ($LASTEXITCODE -ne 0) { throw "signalith $($args -join ' ') failed with exit code $LASTEXITCODE" }
}
function Invoke-Check([string]$Mode) {
  & python $check $Mode $web $agents "$work\ca.pem" "$work\state.json"
  if ($LASTEXITCODE -ne 0) {
    Get-Content "$env:ProgramData\Signalith\signalith.log" -Tail 60 -ErrorAction SilentlyContinue
    throw "restore-check.py $Mode failed"
  }
}

Write-Host "== A new install, with data in it"
Invoke-Msi "/i" "$env:RUNNER_TEMP\restore-install.log"
Wait-Ready
Copy-Item "$env:ProgramData\Signalith\tls\ca.pem" "$work\ca.pem"
$env:FIRST_PASSWORD = (& $exe initial-password).Trim()
Invoke-Check seed
Remove-Item Env:FIRST_PASSWORD
# The OpenSearch release, kept to install again without downloading it.
$zip = Get-ChildItem "$env:ProgramData\SignalithOpenSearch\download" -Filter "opensearch-*" | Select-Object -First 1
if ($zip) { Copy-Item $zip.FullName $work; $zip = Join-Path $work $zip.Name }

Write-Host "== Back up, while Signalith runs"
Invoke-Signalith opensearch snapshot create
Invoke-Signalith backup -o "$work\signalith-backup.zip"
if (-not (Test-Path "$work\signalith-backup.master-key.zip")) { throw "no master key file next to the backup" }
# Copied off the computer, as docs/backup.md says.
Copy-Item -Recurse "$env:ProgramData\SignalithOpenSearch\snapshots" "$work\snapshots"

Write-Host "== Wipe: uninstall, and delete Signalith's and OpenSearch's folders"
Invoke-Msi "/x" "$env:RUNNER_TEMP\restore-uninstall.log"
Remove-Item -Recurse -Force "$env:ProgramData\Signalith", "$env:ProgramData\SignalithOpenSearch"
if (Get-Service Signalith, SignalithOpenSearch -ErrorAction SilentlyContinue) { throw "a service is left" }

Write-Host "== A new install, then restore"
$props = @()
if ($zip) { $props = @("OPENSEARCHZIP=`"$zip`"") }
Invoke-Msi "/i" "$env:RUNNER_TEMP\restore-reinstall.log" $props
Wait-Ready
Stop-Service Signalith
Copy-Item -Recurse "$work\snapshots\*" "$env:ProgramData\SignalithOpenSearch\snapshots"
$list = & $exe opensearch snapshot list
if ($LASTEXITCODE -ne 0) { throw "snapshot list failed" }
$list | Write-Host
$name = ($list | Where-Object { ($_ -split "`t")[1] -eq "SUCCESS" } | Select-Object -Last 1) -split "`t" | Select-Object -First 1
if (-not $name) { throw "no snapshot listed" }
Invoke-Signalith opensearch snapshot restore $name
Invoke-Signalith restore -yes -master-key "$work\signalith-backup.master-key.zip" "$work\signalith-backup.zip"
Start-Service Signalith
Wait-Ready
Invoke-Signalith cluster accept-restore -yes

Write-Host "== Everything is back"
Invoke-Check verify
Invoke-Signalith audit verify
Remove-Item -Recurse -Force $work
Write-Host "A Windows install comes back from a backup."
