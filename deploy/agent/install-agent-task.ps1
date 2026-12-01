# Install (or remove) the QuantaWatch host agent as a scheduled task that runs
# as SYSTEM - for Windows Server (incl. Datacenter / Server Core) fleets and
# unattended workstations. Run from an elevated PowerShell:
#
#   .\install-agent-task.ps1 -Url https://gateway:9091 -Token <token> [-Mode active] [-Every Daily|Hourly] [-At 03:00] [-RunNow]
#   .\install-agent-task.ps1 -Uninstall
#
# The enrollment token is written to %ProgramData%\QuantaWatch\agent.json with
# an ACL limited to SYSTEM and Administrators - never onto the task's command
# line, where any user could read it. The agent script is copied from this
# folder, or downloaded from the gateway (<Url>/api/endpoints/agent.ps1) when
# it is not next to this installer.
#
# Note: a SYSTEM task sees machine-wide engines (Docker Engine / containerd on
# Windows Server, Hyper-V) but not per-user ones (Docker Desktop, WSL distros).
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
  [Parameter(ParameterSetName = 'Install', Mandatory = $true)] [string]$Url,
  [Parameter(ParameterSetName = 'Install', Mandatory = $true)] [string]$Token,
  [Parameter(ParameterSetName = 'Install')] [ValidateSet('passive', 'active')] [string]$Mode = 'passive',
  [Parameter(ParameterSetName = 'Install')] [ValidateSet('Daily', 'Hourly')] [string]$Every = 'Daily',
  [Parameter(ParameterSetName = 'Install')] [string]$At = '03:00',
  [Parameter(ParameterSetName = 'Install')] [switch]$Insecure,
  [Parameter(ParameterSetName = 'Install')] [switch]$RunNow,
  [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)] [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$TaskName = 'QuantaWatch Agent'
$AgentDir = Join-Path $env:ProgramFiles 'QuantaWatch\Agent'
$CfgDir = Join-Path $env:ProgramData 'QuantaWatch'
$CfgFile = Join-Path $CfgDir 'agent.json'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this from an elevated PowerShell.' }

if ($Uninstall) {
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
  Remove-Item -LiteralPath $CfgFile -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $AgentDir -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Removed '$TaskName', its configuration and agent script."
  return
}

# 1) Agent script.
New-Item -ItemType Directory -Force -Path $AgentDir | Out-Null
$dest = Join-Path $AgentDir 'qw-agent.ps1'
$local = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'qw-agent.ps1' } else { $null }
if ($local -and (Test-Path $local)) {
  Copy-Item -LiteralPath $local -Destination $dest -Force
} else {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $dl = @{ Uri = "$($Url.TrimEnd('/'))/api/endpoints/agent.ps1"; OutFile = $dest; UseBasicParsing = $true }
  if ($Insecure -and $PSVersionTable.PSVersion.Major -ge 6) { $dl.SkipCertificateCheck = $true }
  elseif ($Insecure) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
  Invoke-WebRequest @dl
}

# 2) Configuration with a locked-down ACL (SYSTEM + Administrators only).
New-Item -ItemType Directory -Force -Path $CfgDir | Out-Null
$cfg = [ordered]@{ url = $Url; token = $Token; mode = $Mode; insecure = $(if ($Insecure) { '1' } else { '0' }) }
[IO.File]::WriteAllText($CfgFile, ($cfg | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
$acl = New-Object Security.AccessControl.FileSecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
  $id = (New-Object Security.Principal.SecurityIdentifier($sid))
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
}
Set-Acl -LiteralPath $CfgFile -AclObject $acl

# 3) Scheduled task as SYSTEM, with a random delay so a fleet doesn't report at once.
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$dest`""
$start = [datetime]::Today.Add([timespan]::Parse($At))
if ($Every -eq 'Hourly') {
  $trigger = New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Hours 1) -RandomDelay (New-TimeSpan -Minutes 10)
} else {
  $trigger = New-ScheduledTaskTrigger -Daily -At $start -RandomDelay (New-TimeSpan -Minutes 30)
}
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
  -Description "QuantaWatch read-only crypto inventory ($Mode mode) -> $Url" -Force | Out-Null

Write-Host "Installed '$TaskName' ($Every, $Mode mode) running $dest as SYSTEM."
Write-Host "Config: $CfgFile (SYSTEM/Administrators only)."
if ($RunNow) { Start-ScheduledTask -TaskName $TaskName; Write-Host 'Started a first run now.' }
