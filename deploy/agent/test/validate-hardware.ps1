# CI only: assert the hardware facts an agent collected - the schema the
# gateway's hardware upgrade engine reads, and must-have values: CPU vendor and
# model, crypto extension flags, memory, platform manufacturer, TPM / Apple
# Secure Enclave presence (against what the runner itself reports) and, for a
# full report, the OS crypto provider's PQC facts. Runs under PowerShell 7 on
# Windows, Linux and macOS.
#
#   pwsh validate-hardware.ps1 -Report report.json [-Expect hw-expect.json]
#
# -Report takes a full agent report (qw-agent.ps1 / qw-agent.sh) or the output
# of hardware-facts.ps1 ({ psVersion, os, hardware }). -Expect is optional:
#   { "arch": "x86_64" | "arm64",
#     "tpmPresent": true | false,      # Linux / Windows: what the OS reports
#     "secureEnclave": true | false,   # macOS: AppleSEPManager in the IORegistry
#     "macosMajor": 26 }
param(
  [Parameter(Mandatory = $true)] [string]$Report,
  [string]$Expect
)
$ErrorActionPreference = 'Stop'
$failures = [System.Collections.Generic.List[string]]::new()
function Check([bool]$cond, [string]$what) {
  if ($cond) { Write-Host "  ok   $what" } else { Write-Host "  FAIL $what"; $failures.Add($what) }
}
function Test-Bool($v) { return ($v -is [bool]) }

$r = Get-Content -Raw -LiteralPath $Report | ConvertFrom-Json
$exp = if ($Expect -and (Test-Path $Expect)) { Get-Content -Raw $Expect | ConvertFrom-Json } else { $null }
$full = $null -ne $r.agentVersion
$hw = $r.hardware
$osKind = if ($full) { "$($r.osKind)" } else { "$($r.os)" }
Write-Host "Hardware facts in $Report ($(if ($full) { "agent report, $($r.agentVersion), $($r.os)" } else { "hardware-facts.ps1 under PowerShell $($r.psVersion)" }))"

Check ($null -ne $hw) 'hardware section present'
if ($null -eq $hw) { Write-Host "::error::no hardware section in $Report"; exit 1 }
$cpu = $hw.cpu
Check ($null -ne $cpu) 'cpu present'
$arch = "$($cpu.arch)" -replace '^(amd64|x64)$', 'x86_64' -replace '^aarch64$', 'arm64'
Check ([bool]$arch) "cpu.arch ($($cpu.arch))"
if ($exp -and $exp.arch) { Check ($arch -eq $exp.arch) "cpu.arch is $($exp.arch)" }
Check ([bool]"$($cpu.vendor)".Trim()) "cpu.vendor ($($cpu.vendor))"
Check ([bool]"$($cpu.model)".Trim()) "cpu.model ($($cpu.model))"
$ext = $cpu.extensions
Check ($null -ne $ext) "cpu.extensions present (source: $($cpu.extensionsSource))"
$src = "$($cpu.extensionsSource)"
if ($arch -eq 'x86_64') {
  # Every CPU a CI runner (or any x86-64 server from the last decade) runs on
  # has AES-NI and PCLMULQDQ; a false here is a collection bug. Windows
  # PowerShell 5.1 has no way to ask (IsProcessorFeaturePresent has no AES
  # flag), so there they are null - "unknown", never false.
  if ($src -match '\.NET intrinsics|/proc/cpuinfo|sysctl') {
    Check ($ext.aes -eq $true) "AES-NI reported ($($ext.aes))"
    Check ($ext.pclmulqdq -eq $true) "PCLMULQDQ reported ($($ext.pclmulqdq))"
  } else {
    Check ($null -eq $ext.aes -or (Test-Bool $ext.aes)) "AES-NI unknown or boolean ($($ext.aes))"
  }
  Check (Test-Bool $ext.avx2) "AVX2 is a boolean ($($ext.avx2))"
  if ($src -match 'IsProcessorFeaturePresent|/proc/cpuinfo|sysctl') { Check ($ext.sse42 -eq $true) "SSE4.2 reported ($($ext.sse42))" }
} elseif ($arch -eq 'arm64') {
  Check ($ext.arm_aes -eq $true) "Arm AES reported ($($ext.arm_aes))"
  Check ($ext.arm_sha2 -eq $true) "Arm SHA-256 reported ($($ext.arm_sha2))"
}
Check ([double]$hw.memory.totalGiB -gt 0) "memory.totalGiB ($($hw.memory.totalGiB))"
Check ([bool]"$($hw.system.manufacturer)".Trim()) "system.manufacturer ($($hw.system.manufacturer) / $($hw.system.model))"

# Root of trust: the report's `tpm` (full report) or hardware.tpm (Linux /
# Windows), compared with what the runner itself says.
if ($full) {
  if ($osKind -eq 'macos') {
    Check ($null -ne $r.tpm) 'tpm / Secure Enclave section present'
    if ($exp -and $null -ne $exp.secureEnclave) {
      Check ([bool]$r.tpm.present -eq [bool]$exp.secureEnclave) "Secure Enclave present = $($exp.secureEnclave) ($($r.tpm.present), detection $($r.tpm.detection))"
    }
    if ($r.tpm.present) {
      Check ($r.tpm.kind -eq 'secure-enclave') "kind secure-enclave ($($r.tpm.kind))"
      Check (@($r.tpm.algorithms) -contains 'ecc-p256') 'Secure Enclave algorithms: ecc-p256'
    }
  } else {
    if ($osKind -like 'windows*' -and $r.platform.elevated -ne $true) {
      # Get-Tpm / Win32_Tpm need an elevated agent; CI runners are elevated.
      Check $false 'agent ran elevated (the TPM can only be read elevated on Windows)'
    } elseif ($exp -and $null -ne $exp.tpmPresent) {
      Check ($null -ne $r.tpm) 'tpm section present'
      Check ([bool]$r.tpm.present -eq [bool]$exp.tpmPresent) "TPM present = $($exp.tpmPresent) ($($r.tpm.present))"
      if ($exp.tpmPresent) { Check ([bool]"$($r.tpm.version)") "TPM version ($($r.tpm.version))" }
    }
  }
  # OS crypto provider: PQC capability must be answered (true/false), not
  # left unknown, on every supported OS.
  $oc = $r.osCrypto
  Check ($null -ne $oc) 'osCrypto present'
  Check ([bool]"$($oc.provider)") "osCrypto.provider ($($oc.provider))"
  Check (Test-Bool $oc.mlKem) "osCrypto.mlKem is a boolean ($($oc.mlKem))"
  Check (Test-Bool $oc.mlDsa) "osCrypto.mlDsa is a boolean ($($oc.mlDsa))"
  if ($osKind -eq 'macos' -and $exp -and $exp.macosMajor) {
    Check ([bool]$oc.mlKem -eq ([int]$exp.macosMajor -ge 26)) "CryptoKit ML-KEM matches macOS $($exp.macosMajor) ($($oc.mlKem))"
  }
} elseif ($exp -and $null -ne $exp.tpmPresent -and $osKind -eq 'linux') {
  Check (([bool]$hw.tpm.present) -eq [bool]$exp.tpmPresent) "hardware.tpm present = $($exp.tpmPresent) ($($hw.tpm.present))"
}

if ($failures.Count -gt 0) {
  Write-Host "::error::$($failures.Count) hardware check(s) failed for $Report"
  exit 1
}
Write-Host "All hardware checks passed for $Report"
