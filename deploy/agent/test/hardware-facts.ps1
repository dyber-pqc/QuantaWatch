# CI / lab only: run qw-agent.ps1's hardware collection (Get-QwHardwareFacts)
# on its own and print { psVersion, os, hardware } as JSON, without the rest of
# the inventory. The functions are lifted out of the agent with the PowerShell
# parser, so this exercises the exact code the agent ships - including the
# PowerShell 7 paths (.NET hardware intrinsics; procfs / sysctl off Windows).
# Works on Windows PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).
#
#   pwsh hardware-facts.ps1 [-Out hw.json]
param(
  [string]$Out,
  [string]$Agent
)
$ErrorActionPreference = 'SilentlyContinue'
if (-not $Agent) { $Agent = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '../qw-agent.ps1' }

$tokens = $null; $errs = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Agent).Path, [ref]$tokens, [ref]$errs)
if ($errs -and $errs.Count -gt 0) { Write-Error -ErrorAction Continue "qw-agent.ps1 does not parse: $($errs[0].Message)"; exit 2 }

$want = @('Get-QwHardwareFacts', 'Get-QwHardwareFactsUnix', 'Set-QwIntrinsicFlags')
$parts = New-Object System.Collections.Generic.List[string]
foreach ($f in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
  if ($want -contains $f.Name) { $parts.Add($f.Extent.Text) }
}
if ($parts.Count -ne $want.Count) { Write-Error -ErrorAction Continue "expected $($want.Count) hardware functions in qw-agent.ps1, found $($parts.Count)"; exit 2 }
# The agent sets this before collecting.
$langMode = "$($ExecutionContext.SessionState.LanguageMode)"
. ([scriptblock]::Create($parts -join "`n"))

$onWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
$result = [ordered]@{
  psVersion = "$($PSVersionTable.PSVersion)"
  psEdition = "$($PSVersionTable.PSEdition)"
  os        = $(if ($onWindows) { 'windows' } elseif ($IsMacOS) { 'macos' } else { 'linux' })
  hardware  = (Get-QwHardwareFacts)
}
$json = $result | ConvertTo-Json -Depth 8
if ($Out) { [IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding($false))) }
$json
