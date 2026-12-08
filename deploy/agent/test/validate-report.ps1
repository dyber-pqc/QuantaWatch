# CI only: assert that a host-agent report is well-formed and that it really
# observed this machine. Runs under PowerShell 7 on Windows, Linux and macOS.
#
#   pwsh validate-report.ps1 -Report report.json -Mode passive|active [-Expect qw-expect.json] [-RequireDatacenter]
param(
  [Parameter(Mandatory = $true)] [string]$Report,
  [ValidateSet('passive', 'active')] [string]$Mode = 'passive',
  [string]$Expect,
  [switch]$RequireDatacenter
)
$ErrorActionPreference = 'Stop'
$failures = [System.Collections.Generic.List[string]]::new()
function Check([bool]$cond, [string]$what) {
  if ($cond) { Write-Host "  ok   $what" } else { Write-Host "  FAIL $what"; $failures.Add($what) }
}

$raw = Get-Content -Raw -LiteralPath $Report
$r = $raw | ConvertFrom-Json            # throws on invalid JSON
$exp = if ($Expect -and (Test-Path $Expect)) { Get-Content -Raw $Expect | ConvertFrom-Json } else { $null }
Write-Host "Report $Report - $($r.hostname) / $($r.os) / $($r.osKind) / $($r.scanMode) ($($raw.Length) bytes)"
foreach ($w in @($r.warnings)) { if ($w) { Write-Host "  note $w" } }

Check ([bool]$r.hostname) 'hostname present'
Check ($r.agentVersion -like 'qw-agent/2.*') 'agent version 2.x'
Check ($r.scanMode -eq $Mode) "scanMode = $Mode"
Check ($null -ne $r.listeners) 'listeners array present'
Check (@($r.listeners).Count -gt 0) 'at least one listener observed'
Check (@($r.runtimes).Count -gt 0) 'at least one runtime observed'
# Hardware facts for the upgrade engine (no elevation needed for these).
Check ($null -ne $r.hardware) 'hardware facts section present'
Check ([bool]$r.hardware.cpu.model) "CPU model reported ($($r.hardware.cpu.model))"
Check ($null -ne $r.hardware.cpu.extensions) 'CPU extension flags reported'
if (-not $r.platform.virtualMachine -and $r.osKind -ne 'macos') {
  Check ([bool]$r.hardware.firmware.version) "firmware version reported ($($r.hardware.firmware.vendor) $($r.hardware.firmware.version))"
}

if ($r.osKind -like 'windows*') {
  $p = $r.platform
  Check ($r.osKind -eq 'windows-server') 'osKind = windows-server'
  Check ($p.productType -in @('server', 'domain_controller')) "productType server ($($p.productType))"
  if ($RequireDatacenter) { Check ("$($p.edition) $($r.os)" -match 'Datacenter') "Datacenter edition ($($p.edition))" }
  Check ($p.elevated -eq $true) 'ran elevated'
  Check ($p.languageMode -eq 'FullLanguage') 'FullLanguage mode'
  Check ($null -ne $r.osCrypto -and $null -ne $r.osCrypto.mlKem) "CNG PQC queried (ML-KEM=$($r.osCrypto.mlKem), ML-DSA=$($r.osCrypto.mlDsa))"
  Check (@($r.tlsConfig.protocols).Count -eq 6) 'SChannel protocols (6)'
  Check (@($r.tlsConfig.cipherSuites).Count -gt 0) "SChannel cipher suites ($(@($r.tlsConfig.cipherSuites).Count))"
  Check ($null -ne $r.serviceConfig.rdp) 'RDP config read'
  Check ($null -ne $r.serviceConfig.smb) 'SMB config read'
  Check ($null -ne $r.serviceConfig.kerberos) 'Kerberos config read'
  Check (@($r.certificates).Count -gt 0) "machine certificates ($(@($r.certificates).Count))"
  Check ($null -ne $r.diskEncryption) 'disk encryption reported'
  Check ($null -ne $r.secureBoot) 'Secure Boot reported (elevated)'
  Check (@($r.runtimes | Where-Object { $_.name -eq 'dotnet-framework' }).Count -eq 1) '.NET Framework detected'

  if ($exp -and $exp.adcs) {
    $ca = @($r.serviceConfig.adcs) | Where-Object { $_.name -like 'QW-CI-Root*' } | Select-Object -First 1
    Check ($null -ne $ca) 'AD CS CA reported'
    if ($ca) {
      Check ($ca.keyAlgorithm -match 'RSA') "CA key algorithm RSA ($($ca.keyAlgorithm))"
      Check ($ca.keyBits -eq 2048) "CA key 2048 bits ($($ca.keyBits))"
      Check ($ca.hashAlgorithm -match 'SHA256') "CA hash SHA256 ($($ca.hashAlgorithm))"
    }
  }
  if ($exp -and $exp.dnssec) {
    Check (@($r.serviceConfig.dnssec | Where-Object { $_.zone -eq 'qw-ci.test' }).Count -gt 0) 'DNSSEC signing keys reported'
  }
  if ($exp -and $exp.iis) {
    $l443 = @($r.listeners) | Where-Object { $_.port -eq 443 } | Select-Object -First 1
    Check ($null -ne $l443) 'IIS listener on 443 observed'
    if ($Mode -eq 'active' -and $l443) {
      $pr = $l443.probe
      Check ($pr.ok -eq $true) "443 handshake ok ($($pr.error))"
      Check ("$($pr.tlsVersion)" -match '^TLS 1\.[23]$') "443 negotiated $($pr.tlsVersion)"
      Check ([bool]$pr.keyExchange) "443 key exchange identified ($($pr.keyExchange))"
      Check ($pr.certKeyBits -eq 2048) "443 certificate RSA-2048 ($($pr.certKeyAlgorithm)-$($pr.certKeyBits))"
    }
  }
  if ($exp -and $exp.docker) {
    $eng = @($r.containers.engines) | Where-Object { $_.name -eq 'docker' } | Select-Object -First 1
    Check ($null -ne $eng) 'Docker engine reported'
    Check ($eng.osType -eq 'windows') "Docker osType windows ($($eng.osType))"
    Check (@($r.containers.items | Where-Object { $_.name -eq 'qw-ci-nano' }).Count -eq 1) 'running Windows container reported'
  }
  if ($Mode -eq 'active') {
    Check (@($r.listeners | Where-Object { $_.probe }).Count -gt 0) 'listeners were probed'
  }
} else {
  Check ($r.osKind -in @('linux', 'macos')) "osKind unix ($($r.osKind))"
  Check (@($r.runtimes | Where-Object { $_.name -in @('openssl', 'libressl') }).Count -gt 0) 'OpenSSL/LibreSSL detected'
  Check ($null -ne $r.diskEncryption) 'disk encryption reported'
  if ($r.osKind -eq 'macos') {
    Check ($r.os -like 'macOS*') "macOS version string ($($r.os))"
    Check ($null -ne $r.osCrypto) 'CryptoKit PQC status reported'
  }
  if ($exp -and $exp.docker) {
    $ct = @($r.containers.items) | Where-Object { $_.name -eq 'qw-ci-py' } | Select-Object -First 1
    Check ($null -ne $ct) 'running container reported'
    Check (@($ct.runtimes | Where-Object { $_.name -eq 'python' }).Count -gt 0) 'container Python runtime identified'
    if ($Mode -eq 'active') {
      Check (@($ct.runtimes | Where-Object { $_.tlsLibrary -match 'OpenSSL' }).Count -gt 0) 'container OpenSSL identified by exec probe'
    }
  }
  if ($Mode -eq 'active' -and $exp -and $exp.tls) {
    $pq = @($r.listeners) | Where-Object { $_.port -eq [int]$exp.tls } | Select-Object -First 1
    Check ($pq.probe.ok -eq $true) "test TLS server on $($exp.tls) probed ($($pq.probe.error))"
    Check ("$($pq.probe.tlsVersion)" -match '^TLS 1\.[23]$') "negotiated $($pq.probe.tlsVersion) / $($pq.probe.keyExchange)"
  }
}

# SQL Server listeners: {"sqlserver":[{"port":1433,"encryption":"off"}, ...]}
if ($Mode -eq 'active' -and $exp -and $exp.sqlserver) {
  foreach ($s in @($exp.sqlserver)) {
    $pr = (@($r.listeners) | Where-Object { $_.port -eq [int]$s.port } | Select-Object -First 1).probe
    Check ($pr.ok -eq $true -and $pr.startTls -eq 'tds') "SQL Server on $($s.port) fingerprinted via TDS ($($pr.kind)/$($pr.startTls) $($pr.error))"
    Check ($pr.tdsEncryption -eq $s.encryption) "SQL Server $($s.port) ENCRYPTION $($s.encryption) ($($pr.tdsEncryption))"
    Check ("$($pr.tlsVersion)" -match '^TLS 1\.[0-3]$' -and [bool]$pr.keyExchange) "SQL Server $($s.port) TLS $($pr.tlsVersion) / $($pr.keyExchange)"
    Check ($pr.certKeyBits -gt 0) "SQL Server $($s.port) certificate $($pr.certKeyAlgorithm)-$($pr.certKeyBits)"
    # Optional exact values (SQL Server on Windows, configured by the job).
    if ($s.tlsVersion) { Check ("$($pr.tlsVersion)" -match $s.tlsVersion) "SQL Server $($s.port) TLS version matches '$($s.tlsVersion)'" }
    if ($s.cipher) { Check ("$($pr.cipher)" -match $s.cipher) "SQL Server $($s.port) cipher $($pr.cipher) matches '$($s.cipher)'" }
    if ($s.certKeyAlgorithm) { Check ("$($pr.certKeyAlgorithm)" -match $s.certKeyAlgorithm) "SQL Server $($s.port) certificate key algorithm matches '$($s.certKeyAlgorithm)'" }
    if ($s.certKeyBits) { Check ([int]$pr.certKeyBits -eq [int]$s.certKeyBits) "SQL Server $($s.port) certificate key is $($s.certKeyBits) bits" }
    if ($s.certSubject) { Check ("$($pr.certSubject)" -match $s.certSubject) "SQL Server $($s.port) serves the configured certificate ($($pr.certSubject))" }
  }
}

if ($failures.Count -gt 0) {
  Write-Host "::error::$($failures.Count) check(s) failed for $Report"
  exit 1
}
Write-Host "All checks passed for $Report"
