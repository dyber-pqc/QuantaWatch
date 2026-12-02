# CI / lab only: run qw-agent.ps1's active listener probe against ONE port and
# print the probe object as JSON, without running the rest of the inventory.
# The probe functions are lifted out of the agent with the PowerShell parser,
# so this exercises the exact code the agent ships. Works on Windows
# PowerShell 5.1 and PowerShell 7 (Windows, Linux, macOS).
#
#   pwsh probe-listener.ps1 -Port 1433 [-Address 127.0.0.1] [-Process sqlservr]
#        [-ExpectTdsEncryption off|on|required|not_supported|strict] [-ExpectStrict]
#
# With an -Expect* switch it asserts a complete SQL Server TLS fingerprint and
# exits 1 on any failed check.
param(
  [Parameter(Mandatory = $true)] [int]$Port,
  [string]$Address = '127.0.0.1',
  [string]$Process = '',
  [string]$Agent,
  [string]$ExpectTdsEncryption,
  [switch]$ExpectStrict
)
$ErrorActionPreference = 'SilentlyContinue'
# ($PSScriptRoot is not available in param defaults on Windows PowerShell 5.1.)
if (-not $Agent) { $Agent = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '../qw-agent.ps1' }

$tokens = $null; $errs = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Agent).Path, [ref]$tokens, [ref]$errs)
if ($errs -and $errs.Count -gt 0) { Write-Error -ErrorAction Continue "qw-agent.ps1 does not parse: $($errs[0].Message)"; exit 2 }

# Every function, plus the lookup tables the probes read.
$vars = @('TlsVersions', 'TlsGroups', 'TlsSuites', 'HrrRandom', 'PqcOids', 'EcCurveBits', 'StartTlsPorts', 'TdsEncryption')
$parts = New-Object System.Collections.Generic.List[string]
foreach ($a in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [Management.Automation.Language.VariableExpressionAst] }, $true)) {
  if ($vars -contains $a.Left.VariablePath.UserPath) { $parts.Add($a.Extent.Text) }
}
foreach ($f in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $parts.Add($f.Extent.Text) }
$rdpPort = 3389
. ([scriptblock]::Create($parts -join "`n"))

$probe = Invoke-ListenerProbe ([ordered]@{ port = $Port; address = $Address; addresses = @($Address); process = $Process; exposed = $false })
$probe | ConvertTo-Json -Depth 5

if (-not $ExpectTdsEncryption -and -not $ExpectStrict) { exit 0 }
$fail = 0
function Check([bool]$cond, [string]$what) {
  if ($cond) { Write-Host "  ok   $what" } else { Write-Host "  FAIL $what"; $script:fail++ }
}
Check ($probe.ok -eq $true) "probe ok ($($probe.error))"
Check ($probe.kind -eq 'tls' -and $probe.startTls -eq 'tds') "kind tls / startTls tds ($($probe.kind) / $($probe.startTls))"
# A strict-only server never answers a plaintext PRELOGIN, so has no version.
if ($probe.tdsEncryption -ne 'strict') { Check ([bool]$probe.serverVersion) "server version ($($probe.serverVersion))" }
if ($ExpectTdsEncryption) { Check ($probe.tdsEncryption -eq $ExpectTdsEncryption) "ENCRYPTION = $ExpectTdsEncryption ($($probe.tdsEncryption))" }
if ($ExpectTdsEncryption -ne 'not_supported') {
  Check ("$($probe.tlsVersion)" -match '^TLS 1\.[0-3]$') "TLS version ($($probe.tlsVersion))"
  Check ([bool]$probe.cipher) "cipher ($($probe.cipher))"
  Check ([bool]$probe.keyExchange) "key exchange ($($probe.keyExchange))"
  Check ([bool]$probe.certKeyAlgorithm -and $probe.certKeyBits -gt 0) "certificate key ($($probe.certKeyAlgorithm)-$($probe.certKeyBits))"
  Check ([bool]$probe.certSignatureAlgorithm) "certificate signature ($($probe.certSignatureAlgorithm))"
  Check ([bool]$probe.certNotAfter) "certificate notAfter ($($probe.certNotAfter))"
}
if ($ExpectStrict) { Check ($probe.tdsStrict -eq $true) "TDS 8.0 strict accepted ($($probe.strict.tlsVersion) / $($probe.strict.keyExchange))" }
if ($fail -gt 0) { Write-Host "::error::$fail SQL Server fingerprint check(s) failed"; exit 1 }
Write-Host 'SQL Server fingerprint complete'
