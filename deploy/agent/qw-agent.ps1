# QuantaWatch host agent (Windows / Windows Server) - read-only crypto inventory.
#
# Supported: Windows 10/11 and Windows Server 2016, 2019, 2022, 2025 (Standard,
# Datacenter, Server Core, Azure Edition) on Windows PowerShell 5.1 or
# PowerShell 7+. Server 2012 R2 works best-effort with WMF 5.1 installed.
#
# PASSIVE mode (default) sends no packets anywhere except the final report. It
# reads: TPM / Secure Boot / measured boot / BitLocker, the CNG post-quantum
# providers, the SChannel TLS configuration, crypto-bearing services (RDP,
# WinRM, SMB, Kerberos, NTLM, LDAP, AD CS, DNSSEC, Hyper-V, OpenSSH), machine
# certificate stores, the listening-socket table and established crypto peers,
# container engines (Docker, containerd, Podman, WSL) and their image metadata,
# and installed language runtimes / bundled OpenSSL builds.
#
# ACTIVE mode additionally handshake-probes THIS host's own listening services
# over loopback (TLS ClientHello offering X25519MLKEM768, RDP X.224
# negotiation, STARTTLS / PostgreSQL SSLRequest, SQL Server TDS PRELOGIN with
# the TLS handshake inside TDS packets and TDS 8.0 strict, SSH banner) and runs
# read-only version commands inside running containers. It never probes other
# hosts and never logs in.
#
# Run from an elevated PowerShell (non-elevated runs work but skip TPM,
# BitLocker, Secure Boot and some service settings):
#
#   $env:QW_URL='https://gateway:9091'; $env:QW_TOKEN='<token>'; .\qw-agent.ps1
#
# Settings (environment variables, or %ProgramData%\QuantaWatch\agent.json with
# keys url / token / mode / insecure):
#   QW_URL, QW_TOKEN      gateway URL and enrollment token (required to report)
#   QW_MODE               passive (default) | active
#   QW_DRYRUN=1           print the report, do not POST it
#   QW_OUT=<path>         also write the report JSON to a file
#   QW_MAX_PROBES=<n>     cap on listeners probed in active mode (default 64)
#   QW_CONTAINER_EXEC=0   in active mode, do not exec inside containers
#   QW_SKIP_BUNDLED=1     skip the Program Files scan for bundled OpenSSL DLLs
#   QW_INSECURE=1         accept an untrusted gateway certificate (labs only)
#
# Exit codes: 0 ok, 2 missing configuration, 3 report rejected / unreachable.

# Everything runs in a child scope so `irm ... | iex` leaves the caller's
# session (preferences, variables) untouched, and errors return instead of
# `exit`ing the caller's shell; a script-file run still sets the exit code.
& {
$QwIsFile = [bool]$PSCommandPath
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$AgentVersion = 'qw-agent/2.0'

# ---------------------------------------------------------------- settings --
$cfg = $null
$cfgPath = Join-Path $env:ProgramData 'QuantaWatch\agent.json'
if (Test-Path $cfgPath) { try { $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json } catch { $cfg = $null } }
function Get-Setting([string]$envName, [string]$cfgName, $default) {
  $v = [Environment]::GetEnvironmentVariable($envName)
  if ($v) { return $v }
  if ($cfg -and $cfg.$cfgName) { return [string]$cfg.$cfgName }
  return $default
}
$QwUrl      = Get-Setting 'QW_URL' 'url' $null
$QwToken    = Get-Setting 'QW_TOKEN' 'token' $null
$Mode       = (Get-Setting 'QW_MODE' 'mode' 'passive').ToLowerInvariant()
$DryRun     = (Get-Setting 'QW_DRYRUN' 'dryRun' '0') -eq '1'
$OutFile    = Get-Setting 'QW_OUT' 'out' $null
$MaxProbes  = [int](Get-Setting 'QW_MAX_PROBES' 'maxProbes' '64')
$ExecInside = (Get-Setting 'QW_CONTAINER_EXEC' 'containerExec' '1') -ne '0'
$SkipBundled= (Get-Setting 'QW_SKIP_BUNDLED' 'skipBundled' '0') -eq '1'
$Insecure   = (Get-Setting 'QW_INSECURE' 'insecure' '0') -eq '1'
if ($Mode -ne 'active') { $Mode = 'passive' }

if (-not $DryRun -and (-not $QwUrl -or -not $QwToken)) {
  Write-Error -ErrorAction Continue "set QW_URL and QW_TOKEN (or QW_DRYRUN=1 to only print the report)"
  if ($QwIsFile) { exit 2 } else { return }
}

$warnings = New-Object System.Collections.Generic.List[string]
$isAdmin = $false
try {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }
if (-not $isAdmin) { $warnings.Add('not elevated: TPM, BitLocker, Secure Boot, measured-boot log and some service settings may be missing') }
$langMode = "$($ExecutionContext.SessionState.LanguageMode)"
if ($langMode -ne 'FullLanguage') { $warnings.Add("PowerShell $langMode mode: .NET-based probes (CNG PQC check, active handshakes) are unavailable") }

# ----------------------------------------------------------------- helpers --
function Get-Reg([string]$path, [string]$name) {
  try { $p = Get-ItemProperty -Path $path -Name $name -ErrorAction Stop; return $p.$name } catch { return $null }
}
function Test-Cmd([string]$name) { return [bool](Get-Command $name -ErrorAction SilentlyContinue) }
function Invoke-Native([string]$exe, [string[]]$argv) {
  # Run a native command, return stdout+stderr lines as strings; never throws.
  try { return @(& $exe @argv 2>&1 | ForEach-Object { "$_" }) } catch { return @() }
}
function ConvertTo-IsoDate($d) { if ($d) { try { return ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { } }; return $null }

$EcCurveBits = @{ '1.2.840.10045.3.1.7' = 256; '1.3.132.0.34' = 384; '1.3.132.0.35' = 521; '1.3.101.110' = 255; '1.3.101.112' = 255 }
$PqcOids = @{
  '2.16.840.1.101.3.4.3.17' = 'ML-DSA-44'; '2.16.840.1.101.3.4.3.18' = 'ML-DSA-65'; '2.16.840.1.101.3.4.3.19' = 'ML-DSA-87'
  '2.16.840.1.101.3.4.4.1' = 'ML-KEM-512'; '2.16.840.1.101.3.4.4.2' = 'ML-KEM-768'; '2.16.840.1.101.3.4.4.3' = 'ML-KEM-1024'
}
function Get-CertFacts($c) {
  # X509Certificate2 -> the fields the gateway classifies.
  $sig = "$($c.SignatureAlgorithm.FriendlyName)"
  if (-not $sig -and $PqcOids.ContainsKey("$($c.SignatureAlgorithm.Value)")) { $sig = $PqcOids["$($c.SignatureAlgorithm.Value)"] }
  if (-not $sig) { $sig = "$($c.SignatureAlgorithm.Value)" }
  $keyOid = "$($c.PublicKey.Oid.Value)"
  $keyAlg = "$($c.PublicKey.Oid.FriendlyName)"
  if ($PqcOids.ContainsKey($keyOid)) { $keyAlg = $PqcOids[$keyOid] }
  $bits = $null
  # KeySize via the base class: PowerShell sees RSAOpenSsl/ECDsaOpenSsl's
  # setter-only override as a write-only property (PowerShell 7 on Linux).
  $ksProp = [Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize')
  try { $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c); if ($rsa) { $bits = $ksProp.GetValue($rsa) } } catch { }
  if (-not $bits) {
    try { $ec = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c); if ($ec) { $bits = $ksProp.GetValue($ec) } } catch { }
  }
  if (-not $bits -and $keyAlg -match 'ECC|EC') {
    try {
      $raw = $c.PublicKey.EncodedParameters.RawData
      foreach ($k in $EcCurveBits.Keys) {
        $der = [Security.Cryptography.CryptoConfig]::EncodeOID($k)
        if ([BitConverter]::ToString($der) -eq [BitConverter]::ToString($raw)) { $bits = $EcCurveBits[$k] }
      }
    } catch { }
  }
  return [ordered]@{
    subject            = "$($c.Subject)"
    signatureAlgorithm = $sig
    keyAlgorithm       = $keyAlg
    keyBits            = $bits
    notAfter           = (ConvertTo-IsoDate $c.NotAfter)
    thumbprint         = "$($c.Thumbprint)"
  }
}

# ---------------------------------------------------------------- platform --
$os  = Get-CimInstance Win32_OperatingSystem
$cs  = Get-CimInstance Win32_ComputerSystem
$cvKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int]("0" + "$($os.BuildNumber)")
$productType = switch ([int]$os.ProductType) { 2 { 'domain_controller' } 3 { 'server' } default { 'workstation' } }
$isServer = $productType -ne 'workstation'
$installType = "$(Get-Reg $cvKey 'InstallationType')"
$ubr = Get-Reg $cvKey 'UBR'
$isVm = [bool]($cs.HypervisorPresent -and ("$($cs.Model) $($cs.Manufacturer)" -match 'Virtual|VMware|KVM|QEMU|Xen|HVM|Amazon EC2|Google|OpenStack|Parallels'))

# Server roles: Get-WindowsFeature where available, otherwise infer from services.
$roles = New-Object System.Collections.Generic.List[string]
if ($isServer -and (Test-Cmd 'Get-WindowsFeature')) {
  try { Get-WindowsFeature -ErrorAction Stop | Where-Object { $_.Installed -and $_.FeatureType -eq 'Role' } | ForEach-Object { $roles.Add($_.Name) } } catch { }
}
if ($roles.Count -eq 0) {
  $svcRole = @{ NTDS = 'AD-Domain-Services'; CertSvc = 'ADCS-Cert-Authority'; DNS = 'DNS'; W3SVC = 'Web-Server'; vmms = 'Hyper-V'; TermServLicensing = 'RDS-Licensing'; adfssrv = 'ADFS-Federation'; IAS = 'NPAS'; HgClientService = 'HostGuardian'; ClusSvc = 'Failover-Clustering'; MSSQLSERVER = 'SQL-Server' }
  foreach ($k in $svcRole.Keys) { if (Get-Service -Name $k -ErrorAction SilentlyContinue) { $roles.Add($svcRole[$k]) } }
}

$report = [ordered]@{
  hostname     = $env:COMPUTERNAME
  fqdn         = $(try { [Net.Dns]::GetHostEntry('').HostName } catch { $env:COMPUTERNAME })
  os           = "$($os.Caption)".Trim()
  osKind       = $(if ($isServer) { 'windows-server' } else { 'windows' })
  agentVersion = $AgentVersion
  scanMode     = $Mode
  platform     = [ordered]@{
    family        = 'windows'
    edition       = "$(Get-Reg $cvKey 'EditionID')"
    build         = $(if ($ubr) { "$build.$ubr" } else { "$build" })
    displayVersion= "$(Get-Reg $cvKey 'DisplayVersion')"
    productType   = $productType
    serverCore    = ($installType -eq 'Server Core')
    virtualMachine= $isVm
    roles         = $roles.ToArray()
    elevated      = $isAdmin
    languageMode  = $langMode
    psVersion     = "$($PSVersionTable.PSVersion)"
  }
}

# --------------------------------------------------------------------- TPM --
$tpmVersion = $null
try {
  $tpm  = Get-Tpm -ErrorAction Stop
  # Unelevated, Get-Tpm returns an empty object instead of throwing.
  if ($null -eq $tpm -or $null -eq $tpm.TpmPresent) { throw 'TPM state not readable' }
  $wtpm = Get-CimInstance -Namespace 'root/cimv2/security/microsofttpm' -ClassName Win32_Tpm
  $tpmVersion = if ($wtpm -and $wtpm.SpecVersion) { ($wtpm.SpecVersion -split ',')[0].Trim() } else { '2.0' }
  $algs = if ($tpmVersion -like '1.2*') { @('rsa2048', 'sha1') } else { @('rsa2048', 'ecc-p256', 'sha256') }
  $report.tpm = [ordered]@{ present = [bool]$tpm.TpmPresent; version = $tpmVersion; manufacturer = "$($wtpm.ManufacturerIdTxt)".Trim(); algorithms = $algs; kind = 'tpm' }
} catch {
  # Get-Tpm needs elevation: unprivileged, "unknown" is the honest answer, so
  # the section is left out rather than reported as "no TPM".
  if ($isAdmin) { $report.tpm = @{ present = $false } }
}

# ------------------------------------------------------------- Secure Boot --
try {
  $sb = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
  $sbo = [ordered]@{ enabled = $sb; signatureAlgorithm = 'RSA-2048/SHA-256' }
  try {
    $db = Get-SecureBootUEFI -Name db -ErrorAction Stop
    $txt = [Text.Encoding]::ASCII.GetString($db.Bytes)
    $sbo.ca2023 = ($txt -match 'Windows UEFI CA 2023')
    $sbo.dbCertificates = @(@('Microsoft Windows Production PCA 2011', 'Windows UEFI CA 2023', 'Microsoft UEFI CA 2023', 'Microsoft Corporation UEFI CA 2011') | Where-Object { $txt.Contains($_) })
  } catch { }
  # The raw key stores, so the gateway can measure what is enrolled (key
  # algorithms, test platform keys) instead of assuming RSA-2048. Public
  # certificates and hashes only; nothing secret is held in these variables.
  $vars = [ordered]@{}
  foreach ($n in 'PK', 'KEK', 'db', 'dbx') {
    try {
      $v = Get-SecureBootUEFI -Name $n -ErrorAction Stop
      if ($v.Bytes -and $v.Bytes.Length -le 1MB) { $vars[$n] = [Convert]::ToBase64String($v.Bytes) }
    } catch { }
  }
  if ($vars.Count -gt 0) { $sbo.variables = $vars }
  $report.secureBoot = $sbo
} catch {
  # PlatformNotSupported = legacy BIOS (genuinely no Secure Boot); access
  # denied = not elevated (unknown, so omit).
  if ($_.Exception -is [PlatformNotSupportedException] -or ($isAdmin -and $_.Exception -isnot [UnauthorizedAccessException])) {
    $report.secureBoot = @{ enabled = $false; note = 'Secure Boot unsupported (legacy BIOS) or disabled' }
  }
}

# ---------------------------------------------------- measured boot (PCRs) --
# The first event of the TCG boot log (Spec ID Event03) lists the active PCR
# hash banks. Fall back to the TPM spec version if the log is unreadable.
$banks = New-Object System.Collections.Generic.List[string]
try {
  $log = Get-ChildItem (Join-Path $env:SystemRoot 'Logs\MeasuredBoot\*.log') -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($log) {
    $fs = [IO.File]::OpenRead($log.FullName); $buf = New-Object byte[] 512; [void]$fs.Read($buf, 0, 512); $fs.Close()
    $evSize = [BitConverter]::ToUInt32($buf, 28); $ev = 32
    if ([Text.Encoding]::ASCII.GetString($buf, $ev, 15) -eq 'Spec ID Event03') {
      $n = [BitConverter]::ToUInt32($buf, $ev + 24)
      for ($i = 0; $i -lt $n -and $i -lt 8; $i++) {
        $id = [BitConverter]::ToUInt16($buf, $ev + 28 + 4 * $i)
        switch ($id) { 4 { $banks.Add('SHA-1') } 11 { $banks.Add('SHA-256') } 12 { $banks.Add('SHA-384') } 13 { $banks.Add('SHA-512') } 18 { $banks.Add('SM3-256') } }
      }
    }
  }
} catch { }
if ($banks.Count -gt 0) {
  $report.measuredBoot = [ordered]@{ present = $true; pcrBank = ($banks -join ', '); source = 'tcg-log' }
} elseif ($report.tpm.present) {
  $report.measuredBoot = [ordered]@{ present = $true; pcrBank = $(if ($tpmVersion -like '1.2*') { 'SHA-1' } else { 'SHA-256' }); source = 'tpm-version' }
}

# ------------------------------------------------- disk encryption (BitLocker)
try {
  $vols = @(Get-BitLockerVolume -ErrorAction Stop)
  $sys = $vols | Where-Object { $_.MountPoint -eq $env:SystemDrive } | Select-Object -First 1
  $vinfo = @($vols | ForEach-Object { [ordered]@{ mountPoint = "$($_.MountPoint)"; volumeType = "$($_.VolumeType)"; protection = "$($_.ProtectionStatus)"; method = "$($_.EncryptionMethod)" } })
  if ($sys) {
    $on = ("$($sys.ProtectionStatus)" -eq 'On') -or ("$($sys.VolumeStatus)" -like 'FullyEncrypted*')
    $method = "$($sys.EncryptionMethod)"
    $bits = if ($method -match '256') { 256 } elseif ($method -match '128') { 128 } else { 256 }
    $report.diskEncryption = [ordered]@{ enabled = [bool]$on; kind = 'BitLocker'; cipher = $method; keyBits = $bits; volumes = $vinfo }
  }
} catch {
  # No BitLocker cmdlet = feature not installed (common on Windows Server):
  # report unencrypted. A failure while unprivileged is "unknown": omit.
  if (-not (Test-Cmd 'Get-BitLockerVolume') -or $isAdmin) {
    $report.diskEncryption = [ordered]@{ enabled = $false; kind = 'none'; note = 'BitLocker not installed or not enabled; hypervisor / SAN-level encryption is not visible to the agent' }
  }
}

# ---------------------------------------------- OS crypto provider (CNG PQC) --
# Ask CNG directly whether the ML-KEM / ML-DSA / SLH-DSA providers exist
# (Windows 11 24H2+ / Server 2025 with the Nov-2025+ updates).
$osCrypto = [ordered]@{ provider = 'CNG'; mlKem = $null; mlDsa = $null; slhDsa = $null }
if ($langMode -eq 'FullLanguage') {
  try {
    if (-not ('QwBcrypt' -as [type])) {
      Add-Type -ErrorAction Stop -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class QwBcrypt {
  [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
  static extern int BCryptOpenAlgorithmProvider(out IntPtr h, string alg, string impl, uint flags);
  [DllImport("bcrypt.dll")]
  static extern int BCryptCloseAlgorithmProvider(IntPtr h, uint flags);
  public static bool Has(string alg) {
    IntPtr h; int s = BCryptOpenAlgorithmProvider(out h, alg, null, 0);
    if (s == 0) { BCryptCloseAlgorithmProvider(h, 0); return true; }
    return false;
  }
}
'@
    }
    $osCrypto.mlKem  = [QwBcrypt]::Has('ML-KEM')
    $osCrypto.mlDsa  = [QwBcrypt]::Has('ML-DSA')
    $osCrypto.slhDsa = [QwBcrypt]::Has('SLH-DSA')
    $osCrypto.detail = "Windows build $build."
  } catch { $warnings.Add('CNG PQC check unavailable (Add-Type blocked)') }
}
$report.osCrypto = $osCrypto

# --------------------------------------------------------------------- FIPS --
# Raw facts only; the gateway parses them. The OS policy flag is context: it
# does not show which crypto module (or which version) a process uses.
$fipsKey = 'HKLM:\System\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy'
$fipsVal = Get-Reg $fipsKey 'Enabled'
$fipsPolicy = [ordered]@{
  platform     = 'windows'
  source       = 'HKLM\System\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy\Enabled'
  configurable = $true
}
if ($null -ne $fipsVal) {
  $fipsPolicy.value = "$fipsVal"
  $fipsPolicy.enabled = ([int]$fipsVal -ne 0)
} elseif (Test-Path $fipsKey) {
  # The value is absent until someone sets the policy: the default is off.
  $fipsPolicy.enabled = $false
  $fipsPolicy.note = 'FipsAlgorithmPolicy\Enabled not set (default: off)'
} else {
  $fipsPolicy.note = 'FipsAlgorithmPolicy key not readable'
}
$fips = [ordered]@{ osPolicy = $fipsPolicy; opensslConfig = @(); providerFiles = @() }
if (Test-Cmd 'openssl') {
  $prov = (Invoke-Native 'openssl' @('list', '-providers') | Select-Object -First 60) -join "`n"
  if ($prov -match '(?i)fips') { $fips.opensslProviders = $prov }
  $dir = Invoke-Native 'openssl' @('version', '-d') | Select-Object -First 1
  $mod = Invoke-Native 'openssl' @('version', '-m') | Select-Object -First 1
  $cfgs = @()
  if ($dir -match '^OPENSSLDIR:\s*"(.*)"') { $d = $Matches[1]; $cfgs += [IO.Path]::Combine($d, 'openssl.cnf'); $cfgs += [IO.Path]::Combine($d, 'fipsmodule.cnf') }
  if ($env:OPENSSL_CONF) { $cfgs += $env:OPENSSL_CONF }
  $cfgOut = @()
  foreach ($f in ($cfgs | Select-Object -Unique)) {
    if (-not $f -or -not (Test-Path -LiteralPath $f -PathType Leaf -ErrorAction SilentlyContinue)) { continue }
    # Section headers and the FIPS-relevant keys only (no comments), and only
    # from a file that mentions FIPS at all.
    $lines = @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*(\[|\.include|fips|activate|default_properties|module-mac|install-|providers|alg_section|openssl_conf)' } | Select-Object -First 200)
    $text = $lines -join "`n"
    if ($text -match '(?i)fips') { $cfgOut += [ordered]@{ path = $f; text = $text } }
  }
  $fips.opensslConfig = $cfgOut
  if ($mod -match '^MODULESDIR:\s*"(.*)"') {
    $fdll = [IO.Path]::Combine($Matches[1], 'fips.dll')
    if (Test-Path -LiteralPath $fdll -PathType Leaf -ErrorAction SilentlyContinue) { $fips.providerFiles = @($fdll) }
  }
}
$report.fips = $fips

# --------------------------------------------------- SChannel TLS settings --
$schRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
$protoDefaults = [ordered]@{
  'SSL 2.0' = $false
  'SSL 3.0' = $false
  # TLS 1.0/1.1 ship disabled by default from Windows 11 24H2 / Server 2025.
  'TLS 1.0' = ($build -lt 26100)
  'TLS 1.1' = ($build -lt 26100)
  'TLS 1.2' = $true
  # SChannel TLS 1.3: Windows Server 2022 (20348) and Windows 11 (22000) onward.
  'TLS 1.3' = ($build -ge 20348)
}
$protocols = foreach ($p in $protoDefaults.Keys) {
  $en = Get-Reg "$schRoot\$p\Server" 'Enabled'
  $dbd = Get-Reg "$schRoot\$p\Server" 'DisabledByDefault'
  if ($null -ne $en -or $null -ne $dbd) {
    $enabled = (($null -eq $en) -or ($en -ne 0)) -and (($null -eq $dbd) -or ($dbd -eq 0))
    [ordered]@{ name = $p; enabled = [bool]$enabled; source = 'registry' }
  } else {
    [ordered]@{ name = $p; enabled = [bool]$protoDefaults[$p]; source = 'default' }
  }
}
$suites = @()
if (Test-Cmd 'Get-TlsCipherSuite') { $suites = @(Get-TlsCipherSuite | ForEach-Object { $_ } | ForEach-Object { "$($_.Name)" } | Where-Object { $_ }) }
if ($suites.Count -eq 0) {
  $f = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' 'Functions'
  if (-not $f) { $f = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' 'Functions' }
  if ($f) { $suites = @(("$f" -split '[,\s]+') | Where-Object { $_ }) }
}
$groups = @()
if (Test-Cmd 'Get-TlsEccCurve') { $groups = @(Get-TlsEccCurve | ForEach-Object { $_ } | ForEach-Object { "$_" } | Where-Object { $_ }) }
$report.tlsConfig = [ordered]@{ stack = 'SChannel'; protocols = @($protocols); cipherSuites = $suites; groups = $groups }

# ---------------------------------------------------------------- services --
$svc = [ordered]@{}

# RDP (Group Policy overrides the listener setting).
$tsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpTcp = "$tsKey\WinStations\RDP-Tcp"
$tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$rdpPort = Get-Reg $rdpTcp 'PortNumber'; if (-not $rdpPort) { $rdpPort = 3389 }
$deny = Get-Reg $tsKey 'fDenyTSConnections'
$polDeny = Get-Reg $tsPol 'fDenyTSConnections'; if ($null -ne $polDeny) { $deny = $polDeny }
$layer = Get-Reg $tsPol 'SecurityLayer'; if ($null -eq $layer) { $layer = Get-Reg $rdpTcp 'SecurityLayer' }
$nla = Get-Reg $tsPol 'UserAuthentication'; if ($null -eq $nla) { $nla = Get-Reg $rdpTcp 'UserAuthentication' }
$minEnc = Get-Reg $tsPol 'MinEncryptionLevel'; if ($null -eq $minEnc) { $minEnc = Get-Reg $rdpTcp 'MinEncryptionLevel' }
$svc.rdp = [ordered]@{
  enabled            = ($deny -eq 0)
  port               = [int]$rdpPort
  securityLayer      = $(switch ($layer) { 0 { 'rdp' } 2 { 'tls' } default { 'negotiate' } })
  nla                = $(if ($null -eq $nla) { $true } else { [bool]$nla })
  minEncryptionLevel = $minEnc
}

# WinRM: listeners from the WSMan provider when possible, else the registry.
if (Get-Service -Name WinRM -ErrorAction SilentlyContinue) {
  $wl = New-Object System.Collections.Generic.List[object]
  try {
    Get-ChildItem WSMan:\localhost\Listener -ErrorAction Stop | ForEach-Object {
      $keys = @($_.Keys); $t = ($keys | Where-Object { $_ -like 'Transport=*' }) -replace 'Transport=', ''
      $port = (Get-ChildItem "WSMan:\localhost\Listener\$($_.Name)\Port" -ErrorAction SilentlyContinue).Value
      $wl.Add([ordered]@{ transport = "$t"; port = $(if ($port) { [int]$port } else { $null }) })
    }
  } catch {
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue | ForEach-Object {
      $t = ($_.PSChildName -split '\+')[-1]
      $wl.Add([ordered]@{ transport = "$t"; port = (Get-Reg $_.PSPath 'Port') })
    }
  }
  $wsSvc = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service'
  $wsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
  $unenc = Get-Reg $wsPol 'AllowUnencryptedTraffic'; if ($null -eq $unenc) { $unenc = Get-Reg $wsSvc 'allow_unencrypted' }
  $basic = Get-Reg $wsPol 'AllowBasic'; if ($null -eq $basic) { $basic = Get-Reg $wsSvc 'auth_basic' }
  try { $u = (Get-Item WSMan:\localhost\Service\AllowUnencrypted -ErrorAction Stop).Value; $unenc = ($u -eq 'true') } catch { }
  try { $b = (Get-Item WSMan:\localhost\Service\Auth\Basic -ErrorAction Stop).Value; $basic = ($b -eq 'true') } catch { }
  if ($wl.Count -gt 0) {
    $svc.winrm = [ordered]@{ listeners = $wl.ToArray(); allowUnencrypted = [bool]$unenc; basicAuth = [bool]$basic }
  }
}

# SMB server.
try {
  $smb = Get-SmbServerConfiguration -ErrorAction Stop
  $svc.smb = [ordered]@{
    smb1           = [bool]$smb.EnableSMB1Protocol
    encryptData    = [bool]$smb.EncryptData
    requireSigning = [bool]$smb.RequireSecuritySignature
    ciphers        = $(if ($smb.PSObject.Properties['EncryptionCiphers']) { "$($smb.EncryptionCiphers)" } else { $null })
  }
} catch { }

# Kerberos / NTLM.
$svc.kerberos = [ordered]@{ supportedEncryptionTypes = (Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes') }
$svc.ntlm = [ordered]@{ lmCompatibilityLevel = (Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel') }

# Domain controller: LDAP signing / channel binding.
if ($productType -eq 'domain_controller') {
  $ntds = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
  $svc.ldap = [ordered]@{ serverIntegrity = (Get-Reg $ntds 'LDAPServerIntegrity'); channelBinding = (Get-Reg $ntds 'LdapEnforceChannelBinding') }
}

# AD CS: the CA's signing key and hash.
$caKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
if (Test-Path $caKey) {
  $cas = New-Object System.Collections.Generic.List[object]
  Get-ChildItem $caKey -ErrorAction SilentlyContinue | ForEach-Object {
    $name = $_.PSChildName; $csp = Join-Path $_.PSPath 'CSP'
    $hash = Get-Reg $csp 'CNGHashAlgorithm'; if (-not $hash) { $hash = Get-Reg $csp 'HashAlgorithm' }
    $ca = [ordered]@{ name = $name; hashAlgorithm = "$hash"; provider = "$(Get-Reg $csp 'Provider')" }
    $thumbs = @(Get-Reg $_.PSPath 'CACertHash')
    if ($thumbs.Count -gt 0) {
      $tp = ("$($thumbs[-1])" -replace '[^0-9A-Fa-f]', '')
      $cert = Get-Item "Cert:\LocalMachine\My\$tp" -ErrorAction SilentlyContinue
      if ($cert) { $f = Get-CertFacts $cert; $ca.keyAlgorithm = $f.keyAlgorithm; $ca.keyBits = $f.keyBits; $ca.notAfter = $f.notAfter }
    }
    $cas.Add($ca)
  }
  if ($cas.Count -gt 0) { $svc.adcs = $cas.ToArray() }
}

# DNSSEC (DNS Server role).
if ((Get-Service -Name DNS -ErrorAction SilentlyContinue) -and (Test-Cmd 'Get-DnsServerZone')) {
  $keys = New-Object System.Collections.Generic.List[object]
  Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { $_.IsSigned } | ForEach-Object {
    $z = $_.ZoneName
    Get-DnsServerSigningKey -ZoneName $z -ErrorAction SilentlyContinue | ForEach-Object {
      $keys.Add([ordered]@{ zone = $z; algorithm = "$($_.CryptoAlgorithm)"; keyType = "$($_.KeyType)"; keyLength = $_.KeyLength })
    }
  }
  if ($keys.Count -gt 0) { $svc.dnssec = $keys.ToArray() }
}

# Hyper-V guests: vTPM / shielding / state + migration encryption.
if ((Get-Service -Name vmms -ErrorAction SilentlyContinue) -and (Test-Cmd 'Get-VM')) {
  $vms = New-Object System.Collections.Generic.List[object]
  Get-VM -ErrorAction SilentlyContinue | Select-Object -First 200 | ForEach-Object {
    $sec = Get-VMSecurity -VMName $_.Name -ErrorAction SilentlyContinue
    $vms.Add([ordered]@{ name = "$($_.Name)"; state = "$($_.State)"; vtpm = [bool]$sec.TpmEnabled; shielded = [bool]$sec.Shielded; encryptState = [bool]$sec.EncryptStateAndVmMigrationTraffic })
  }
  if ($vms.Count -gt 0) { $svc.hyperv = [ordered]@{ vms = $vms.ToArray() } }
}

# OpenSSH server: effective key-exchange list.
$sshd = Get-Command sshd -ErrorAction SilentlyContinue
if (-not $sshd) { $p = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'; if (Test-Path $p) { $sshd = Get-Item $p } }
if ($sshd -and (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
  $exe = if ($sshd.Source) { $sshd.Source } else { $sshd.FullName }
  $kex = @()
  $t = Invoke-Native $exe @('-T') | Where-Object { $_ -match '^kexalgorithms ' } | Select-Object -First 1
  if ($t) { $kex = @(($t -replace '^kexalgorithms ', '') -split ',') }
  if ($kex.Count -eq 0) {
    $conf = Join-Path $env:ProgramData 'ssh\sshd_config'
    $line = Get-Content $conf -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*KexAlgorithms\s' } | Select-Object -First 1
    if ($line) { $kex = @(($line -replace '^\s*KexAlgorithms\s+', '').Trim() -split ',') }
  }
  $ver = (Invoke-Native 'ssh' @('-V') | Select-Object -First 1)
  $svc.sshd = [ordered]@{ kexAlgorithms = $kex; version = "$ver" }
}
$report.serviceConfig = $svc

# ------------------------------------------------------------ SSH host keys --
$keys = @()
$sshDir = Join-Path $env:ProgramData 'ssh'
if (Test-Path $sshDir) {
  $keys = @(Get-ChildItem (Join-Path $sshDir 'ssh_host_*_key.pub') -ErrorAction SilentlyContinue | ForEach-Object {
    $line = Invoke-Native 'ssh-keygen' @('-lf', $_.FullName) | Select-Object -First 1
    if ($line -and $line -match '^\d+') {
      $parts = ($line -split '\s+'); $typ = ($parts[-1] -replace '[()]', '')
      switch ($typ) { 'RSA' { $typ = 'ssh-rsa' } 'ED25519' { $typ = 'ssh-ed25519' } 'ECDSA' { $typ = 'ecdsa-sha2' } }
      [ordered]@{ type = $typ; bits = [int]$parts[0] }
    }
  })
}
$report.sshHostKeys = $keys

# ------------------------------------------------- machine certificate stores
$certs = New-Object System.Collections.Generic.List[object]
foreach ($store in @('My', 'Remote Desktop', 'WebHosting')) {
  Get-ChildItem "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue | Select-Object -First 150 | ForEach-Object {
    $f = Get-CertFacts $_; $f.store = "LocalMachine\$store"; $certs.Add($f)
  }
}
$report.certificates = $certs.ToArray()

# ------------------------------------------------ listeners + crypto peers --
$procNames = @{}
function Get-ProcName([int]$id) {
  if (-not $procNames.ContainsKey($id)) { $procNames[$id] = "$((Get-Process -Id $id -ErrorAction SilentlyContinue).ProcessName)" }
  return $procNames[$id]
}
$listen = @{}
if (Test-Cmd 'Get-NetTCPConnection') {
  Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    $port = [int]$_.LocalPort; $addr = "$($_.LocalAddress)"
    $loop = ($addr -eq '127.0.0.1' -or $addr -eq '::1')
    if (-not $listen.ContainsKey($port)) {
      $listen[$port] = [ordered]@{ port = $port; address = $addr; addresses = @($addr); process = (Get-ProcName $_.OwningProcess); exposed = (-not $loop) }
    } else {
      $l = $listen[$port]; $l.addresses = @($l.addresses + $addr | Select-Object -Unique)
      if (-not $loop) { $l.exposed = $true }
    }
  }
} else {
  # Fallback for hosts without the NetTCPIP module.
  Invoke-Native 'netstat' @('-ano', '-p', 'TCP') | Where-Object { $_ -match '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)' } | ForEach-Object {
    $addr = $Matches[1]; $port = [int]$Matches[2]; $procId = [int]$Matches[3]
    if (-not $listen.ContainsKey($port)) { $listen[$port] = [ordered]@{ port = $port; address = $addr; addresses = @($addr); process = (Get-ProcName $procId); exposed = ($addr -ne '127.0.0.1') } }
  }
}

$cryptoPorts = @(22, 443, 465, 636, 853, 989, 990, 993, 995, 1433, 2376, 3269, 3389, 5061, 5432, 5986, 6443, 8443, 9443)
$peers = @{}
if (Test-Cmd 'Get-NetTCPConnection') {
  Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {
    $cryptoPorts -contains [int]$_.RemotePort -and "$($_.RemoteAddress)" -notmatch '^(127\.|::1$|0\.0\.0\.0)'
  } | ForEach-Object {
    $k = "$($_.RemoteAddress):$($_.RemotePort)"
    if ($peers.ContainsKey($k)) { $peers[$k]['count'] = $peers[$k]['count'] + 1 } else { $peers[$k] = [ordered]@{ remote = $k; process = (Get-ProcName $_.OwningProcess); count = 1 } }
  }
}
$report.connections = @($peers.Values | Sort-Object { - $_['count'] } | Select-Object -First 50)

# ---------------------------------------------------------- active probing --
$TlsVersions = @{ 0x0304 = 'TLS 1.3'; 0x0303 = 'TLS 1.2'; 0x0302 = 'TLS 1.1'; 0x0301 = 'TLS 1.0'; 0x0300 = 'SSL 3.0' }
$TlsGroups = @{ 0x11EC = 'X25519MLKEM768'; 0x11EB = 'SecP256r1MLKEM768'; 0x11ED = 'SecP384r1MLKEM1024'; 0x6399 = 'X25519Kyber768Draft00'; 0x001D = 'X25519'; 0x0017 = 'secp256r1'; 0x0018 = 'secp384r1'; 0x0019 = 'secp521r1'; 0x0100 = 'ffdhe2048'; 0x0101 = 'ffdhe3072' }
$TlsSuites = @{
  0x1301 = 'TLS_AES_128_GCM_SHA256'; 0x1302 = 'TLS_AES_256_GCM_SHA384'; 0x1303 = 'TLS_CHACHA20_POLY1305_SHA256'
  0xC02B = 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256'; 0xC02C = 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384'
  0xC02F = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'; 0xC030 = 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'
  0xCCA8 = 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256'; 0xCCA9 = 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256'
  0xC023 = 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256'; 0xC024 = 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384'
  0xC027 = 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256'; 0xC028 = 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384'
  0xC009 = 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA'; 0xC00A = 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA'
  0xC013 = 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA'; 0xC014 = 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA'
  0x009E = 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256'; 0x009F = 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384'
  0x009C = 'TLS_RSA_WITH_AES_128_GCM_SHA256'; 0x009D = 'TLS_RSA_WITH_AES_256_GCM_SHA384'
  0x003C = 'TLS_RSA_WITH_AES_128_CBC_SHA256'; 0x003D = 'TLS_RSA_WITH_AES_256_CBC_SHA256'
  0x002F = 'TLS_RSA_WITH_AES_128_CBC_SHA'; 0x0035 = 'TLS_RSA_WITH_AES_256_CBC_SHA'
  0x000A = 'TLS_RSA_WITH_3DES_EDE_CBC_SHA'; 0x0005 = 'TLS_RSA_WITH_RC4_128_SHA'; 0x0004 = 'TLS_RSA_WITH_RC4_128_MD5'
}
$HrrRandom = 'CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C'

function Put8($b, [int]$v) { $b.Add([byte]($v -band 0xFF)) }
function Put16($b, [int]$v) { $b.Add([byte](($v -shr 8) -band 0xFF)); $b.Add([byte]($v -band 0xFF)) }
function New-Buf { return , (New-Object 'System.Collections.Generic.List[byte]') }
function Read-Exact($s, [int]$n) {
  $buf = New-Object byte[] $n; $off = 0
  while ($off -lt $n) { $r = $s.Read($buf, $off, $n - $off); if ($r -le 0) { throw 'connection closed' }; $off += $r }
  return , $buf
}

function New-ClientHello([string]$sni, [string]$alpn) {
  # A TLS 1.3-capable ClientHello that offers the PQC hybrid groups first and an
  # EMPTY key_share, so a TLS 1.3 server must answer with a HelloRetryRequest
  # naming the group it picked - no key material needed to learn whether it
  # speaks X25519MLKEM768. TLS 1.2-only servers answer with a plain ServerHello.
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  $rand = New-Object byte[] 32; $rng.GetBytes($rand)
  $sid = New-Object byte[] 32; $rng.GetBytes($sid)
  $ext = New-Buf
  if ($sni -and $sni -notmatch '^[0-9.:]+$') {
    $n = [Text.Encoding]::ASCII.GetBytes($sni)
    Put16 $ext 0x0000; Put16 $ext ($n.Length + 5); Put16 $ext ($n.Length + 3); Put8 $ext 0; Put16 $ext $n.Length; $ext.AddRange($n)
  }
  if ($alpn) {
    $a = [Text.Encoding]::ASCII.GetBytes($alpn)
    Put16 $ext 0x0010; Put16 $ext ($a.Length + 3); Put16 $ext ($a.Length + 1); Put8 $ext $a.Length; $ext.AddRange($a)
  }
  $groups = @(0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101)
  Put16 $ext 0x000A; Put16 $ext (2 + 2 * $groups.Count); Put16 $ext (2 * $groups.Count); foreach ($g in $groups) { Put16 $ext $g }
  Put16 $ext 0x000B; Put16 $ext 2; Put8 $ext 1; Put8 $ext 0
  $sigs = @(0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906, 0x0201, 0x0203)
  Put16 $ext 0x000D; Put16 $ext (2 + 2 * $sigs.Count); Put16 $ext (2 * $sigs.Count); foreach ($s in $sigs) { Put16 $ext $s }
  Put16 $ext 0x002B; Put16 $ext 9; Put8 $ext 8; Put16 $ext 0x0304; Put16 $ext 0x0303; Put16 $ext 0x0302; Put16 $ext 0x0301
  Put16 $ext 0x002D; Put16 $ext 2; Put8 $ext 1; Put8 $ext 1
  Put16 $ext 0x0033; Put16 $ext 2; Put16 $ext 0
  Put16 $ext 0xFF01; Put16 $ext 1; Put8 $ext 0
  $body = New-Buf
  Put16 $body 0x0303; $body.AddRange($rand); Put8 $body 32; $body.AddRange($sid)
  $cs = @($TlsSuites.Keys | Sort-Object { if ($_ -ge 0x1301 -and $_ -le 0x1303) { 0 } else { 1 } })
  Put16 $body (2 * $cs.Count); foreach ($c in $cs) { Put16 $body $c }
  Put8 $body 1; Put8 $body 0
  Put16 $body $ext.Count; $body.AddRange($ext.ToArray())
  $hs = New-Buf; Put8 $hs 1; Put8 $hs (($body.Count -shr 16) -band 0xFF); Put16 $hs ($body.Count -band 0xFFFF); $hs.AddRange($body.ToArray())
  $rec = New-Buf; Put8 $rec 0x16; Put16 $rec 0x0301; Put16 $rec $hs.Count; $rec.AddRange($hs.ToArray())
  return , $rec.ToArray()
}

function Invoke-HelloProbe($stream, [string]$sni, [string]$alpn) {
  $hello = New-ClientHello $sni $alpn
  $stream.Write($hello, 0, $hello.Length); $stream.Flush()
  $hdr = Read-Exact $stream 5
  if ($hdr[0] -eq 0x15) { $a = Read-Exact $stream 2; return @{ ok = $false; error = "TLS alert $($a[1])" } }
  if ($hdr[0] -ne 0x16) { return @{ ok = $false; error = 'not TLS' } }
  $len = ([int]$hdr[3] -shl 8) -bor $hdr[4]
  if ($len -lt 40 -or $len -gt 18432) { return @{ ok = $false; error = 'bad record' } }
  $r = Read-Exact $stream $len
  if ($r[0] -ne 2) { return @{ ok = $false; error = 'no ServerHello' } }
  $p = 4
  $ver = ([int]$r[$p] -shl 8) -bor $r[$p + 1]; $p += 2
  $hrr = ([BitConverter]::ToString($r, $p, 32) -replace '-', '') -eq $HrrRandom; $p += 32
  $p += 1 + $r[$p]
  $suite = ([int]$r[$p] -shl 8) -bor $r[$p + 1]; $p += 3
  $group = $null
  if ($p + 2 -le $r.Length) {
    $end = $p + 2 + (([int]$r[$p] -shl 8) -bor $r[$p + 1]); $p += 2
    while ($p + 4 -le $end -and $p + 4 -le $r.Length) {
      $t = ([int]$r[$p] -shl 8) -bor $r[$p + 1]; $l = ([int]$r[$p + 2] -shl 8) -bor $r[$p + 3]; $p += 4
      if ($t -eq 0x002B -and $l -ge 2) { $ver = ([int]$r[$p] -shl 8) -bor $r[$p + 1] }
      if ($t -eq 0x0033 -and $l -ge 2) { $group = ([int]$r[$p] -shl 8) -bor $r[$p + 1] }
      $p += $l
    }
  }
  $kx = $null
  if ($null -ne $group) { $kx = $TlsGroups[[int]$group]; if (-not $kx) { $kx = ('group 0x{0:X4}' -f $group) } }
  elseif ($TlsSuites.ContainsKey([int]$suite)) {
    $n = $TlsSuites[[int]$suite]
    $kx = if ($n -match '_ECDHE_') { 'ECDHE' } elseif ($n -match '_DHE_') { 'DHE' } elseif ($n -match '^TLS_RSA_') { 'RSA (static)' } else { $null }
  }
  if ($kx -eq 'ECDHE') {
    # TLS 1.2: the curve is named in ServerKeyExchange (ECParameters, RFC 8422),
    # later in the same server flight. Best effort: keep "ECDHE" if not found.
    try {
      $hs = New-Object 'System.Collections.Generic.List[byte]'; $hs.AddRange([byte[]]$r)
      $q = 0; $done = $false; $more = 0
      while (-not $done -and $more -lt 12) {
        while (-not $done -and $q + 4 -le $hs.Count) {
          $mt = $hs[$q]; $ml = ([int]$hs[$q + 1] -shl 16) -bor ([int]$hs[$q + 2] -shl 8) -bor $hs[$q + 3]
          if ($q + 4 + $ml -gt $hs.Count) { break }
          if ($mt -eq 12 -and $ml -ge 3 -and $hs[$q + 4] -eq 3) {
            $g = ([int]$hs[$q + 5] -shl 8) -bor $hs[$q + 6]
            $kx = $TlsGroups[[int]$g]; if (-not $kx) { $kx = ('ECDHE group 0x{0:X4}' -f $g) }
          }
          if ($mt -eq 12 -or $mt -eq 14) { $done = $true }
          $q += 4 + $ml
        }
        if ($done) { break }
        $h2 = Read-Exact $stream 5; $more++
        if ($h2[0] -ne 0x16) { break }
        $hs.AddRange([byte[]](Read-Exact $stream ((([int]$h2[3]) -shl 8) -bor $h2[4])))
      }
    } catch { }
  }
  return @{ ok = $true; version = $TlsVersions[[int]$ver]; suite = $TlsSuites[[int]$suite]; keyExchange = $kx; hrr = $hrr }
}

function Open-Probe([string]$addr, [int]$port, [int]$timeoutMs) {
  $ip = [Net.IPAddress]::Parse($addr)
  $c = New-Object Net.Sockets.TcpClient($ip.AddressFamily)
  $iar = $c.BeginConnect($ip, $port, $null, $null)
  if (-not $iar.AsyncWaitHandle.WaitOne($timeoutMs)) { $c.Close(); throw 'connect timeout' }
  $c.EndConnect($iar)
  $s = $c.GetStream(); $s.ReadTimeout = 3000; $s.WriteTimeout = 3000
  return @{ client = $c; stream = $s }
}

function Invoke-RdpNegotiate($stream, [int]$requested) {
  # X.224 Connection Request + RDP_NEG_REQ (MS-RDPBCGR 2.2.1.1).
  $req = [byte[]](0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, ($requested -band 0xFF), 0x00, 0x00, 0x00)
  $stream.Write($req, 0, $req.Length); $stream.Flush()
  $h = Read-Exact $stream 4
  $len = ([int]$h[2] -shl 8) -bor $h[3]
  $rest = Read-Exact $stream ($len - 4)
  if ($rest.Length -ge 15) {
    $neg = $rest[($rest.Length - 8)..($rest.Length - 1)]
    $val = [BitConverter]::ToUInt32([byte[]]$neg, 4)
    if ($neg[0] -eq 2) { return @{ type = 'rsp'; value = $val } }
    if ($neg[0] -eq 3) { return @{ type = 'failure'; value = $val } }
  }
  return @{ type = 'none'; value = 0 }
}

function Get-SslFacts($stream, [string]$alpn) {
  $cb = [Net.Security.RemoteCertificateValidationCallback] { param($s, $c, $ch, $e) return $true }
  $ssl = New-Object Net.Security.SslStream($stream, $false, $cb)
  $protos = [Security.Authentication.SslProtocols]::Tls12 -bor [Security.Authentication.SslProtocols]::Tls11 -bor [Security.Authentication.SslProtocols]::Tls
  try { $protos = $protos -bor [Security.Authentication.SslProtocols]::Tls13 } catch { }
  if ($alpn -and ('Net.Security.SslClientAuthenticationOptions' -as [type]) -and (Initialize-TdsStream)) {
    # .NET Core 2.1+ (PowerShell 7) can offer ALPN; .NET Framework cannot.
    $ssl = New-Object Net.Security.SslStream($stream, $false)
    $o = New-Object Net.Security.SslClientAuthenticationOptions
    $o.TargetHost = 'localhost'; $o.EnabledSslProtocols = $protos; $o.RemoteCertificateValidationCallback = [QwTdsStream]::AcceptAny
    $o.ApplicationProtocols = New-Object 'System.Collections.Generic.List[Net.Security.SslApplicationProtocol]'
    $o.ApplicationProtocols.Add([Net.Security.SslApplicationProtocol]::new($alpn))
    # [void]: PowerShell binds GetResult on the runtime Task<VoidTaskResult>.
    [void]$ssl.AuthenticateAsClientAsync($o, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
  } else {
    $ssl.AuthenticateAsClient('localhost', $null, $protos, $false)
  }
  $f = [ordered]@{ tlsVersion = "$($ssl.SslProtocol)" -replace '^Tls', 'TLS ' -replace 'TLS 1(\d)', 'TLS 1.$1' -replace '^TLS $', 'TLS 1.0' }
  try { if ($ssl.NegotiatedCipherSuite) { $f.cipher = "$($ssl.NegotiatedCipherSuite)" } } catch { }
  if (-not $f.cipher) { $f.cipher = "$($ssl.CipherAlgorithm)-$($ssl.CipherStrength)" }
  if ($ssl.RemoteCertificate) {
    $c2 = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    $cf = Get-CertFacts $c2
    $f.certSubject = $cf.subject; $f.certSignatureAlgorithm = $cf.signatureAlgorithm; $f.certKeyAlgorithm = $cf.keyAlgorithm; $f.certKeyBits = $cf.keyBits; $f.certNotAfter = $cf.notAfter
  }
  $ssl.Dispose()
  return $f
}

# Ports that upgrade to TLS in-band (STARTTLS-style) and their dialect.
$StartTlsPorts = @{ 21 = 'ftp'; 25 = 'smtp'; 587 = 'smtp'; 110 = 'pop3'; 143 = 'imap'; 389 = 'ldap'; 3268 = 'ldap'; 5432 = 'postgres' }

function Read-Line($stream, [int]$timeoutMs = 3000) {
  # One CRLF-terminated line of a text protocol.
  $sb = New-Object Text.StringBuilder; $one = New-Object byte[] 1
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
    $n = $stream.Read($one, 0, 1)
    if ($n -le 0) { break }
    if ($one[0] -eq 10) { break }
    if ($one[0] -ne 13) { [void]$sb.Append([char]$one[0]) }
  }
  return $sb.ToString()
}
function Send-Line($stream, [string]$line) {
  $b = [Text.Encoding]::ASCII.GetBytes("$line`r`n"); $stream.Write($b, 0, $b.Length); $stream.Flush()
}

function Open-StartTls([string]$addr, [int]$port, [string]$proto) {
  # Connect and run the protocol's plaintext upgrade; returns the connection
  # positioned for a TLS ClientHello, or throws with the server's refusal.
  $c = Open-Probe $addr $port 1500; $s = $c.stream
  switch ($proto) {
    'smtp' {
      $l = Read-Line $s; while ($l -match '^220-') { $l = Read-Line $s }
      if ($l -notmatch '^220') { throw "SMTP greeting: $l" }
      Send-Line $s 'EHLO qw-agent.local'
      $tls = $false
      do { $l = Read-Line $s; if ($l -match '^250[- ]STARTTLS') { $tls = $true } } while ($l -match '^250-')
      if (-not $tls) { throw 'SMTP server does not offer STARTTLS' }
      Send-Line $s 'STARTTLS'; $l = Read-Line $s
      if ($l -notmatch '^220') { throw "SMTP STARTTLS refused: $l" }
    }
    'imap' {
      $l = Read-Line $s; if ($l -notmatch '^\* OK') { throw "IMAP greeting: $l" }
      Send-Line $s 'a1 STARTTLS'
      do { $l = Read-Line $s } while ($l -like '`* *')
      if ($l -notmatch '^a1 OK') { throw "IMAP STARTTLS refused: $l" }
    }
    'pop3' {
      $l = Read-Line $s; if ($l -notmatch '^\+OK') { throw "POP3 greeting: $l" }
      Send-Line $s 'STLS'; $l = Read-Line $s
      if ($l -notmatch '^\+OK') { throw "POP3 STLS refused: $l" }
    }
    'ftp' {
      $l = Read-Line $s; while ($l -match '^220-') { $l = Read-Line $s }
      if ($l -notmatch '^220') { throw "FTP greeting: $l" }
      Send-Line $s 'AUTH TLS'; $l = Read-Line $s
      if ($l -notmatch '^234') { throw "FTP AUTH TLS refused: $l" }
    }
    'ldap' {
      # LDAPv3 ExtendedRequest for StartTLS (OID 1.3.6.1.4.1.1466.20037, RFC 4511).
      $oid = [Text.Encoding]::ASCII.GetBytes('1.3.6.1.4.1.1466.20037')
      $req = [byte[]](@(0x30, ($oid.Length + 7), 0x02, 0x01, 0x01, 0x77, ($oid.Length + 2), 0x80, $oid.Length) + $oid)
      $s.Write($req, 0, $req.Length); $s.Flush()
      $hdr = Read-Exact $s 2
      $len = [int]$hdr[1]
      if ($len -band 0x80) { $nb = $len -band 0x7F; $lb = Read-Exact $s $nb; $len = 0; foreach ($b in $lb) { $len = ($len -shl 8) -bor $b } }
      $body = Read-Exact $s $len
      # ExtendedResponse [APPLICATION 24] = 0x78; its first element is resultCode ENUMERATED (0x0A 0x01 code).
      $i = [Array]::IndexOf($body, [byte]0x78)
      $code = -1
      for ($j = $i; $j -ge 0 -and $j -lt $body.Length - 2; $j++) { if ($body[$j] -eq 0x0A -and $body[$j + 1] -eq 0x01) { $code = $body[$j + 2]; break } }
      if ($code -ne 0) { throw "LDAP StartTLS refused (resultCode $code)" }
    }
    'postgres' {
      $sslReq = [byte[]](0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F); $s.Write($sslReq, 0, 8)
      $a = Read-Exact $s 1
      if ($a[0] -ne 0x53) { throw 'PostgreSQL refused SSL' }
    }
  }
  return $c
}

# SQL Server (TDS). TDS 7.x negotiates encryption in a plaintext PRELOGIN
# message and then runs the TLS handshake *inside* PRELOGIN packets; TDS 8.0
# ("strict") starts with TLS like HTTPS, ALPN tds/8.0. The probe never logs in.
$TdsEncryption = @{ 0 = 'off'; 1 = 'on'; 2 = 'not_supported'; 3 = 'required' }

function Initialize-TdsStream {
  # A Stream that frames everything written into TDS PRELOGIN packets (type
  # 0x12) and strips the TDS packet headers from what it reads, so SslStream
  # and the raw ClientHello probe run unchanged over a TDS 7.x connection.
  # C# 5 only: compiles on .NET Framework 4.x (PS 5.1) and on PowerShell 7.
  if ('QwTdsStream' -as [type]) { return $true }
  try {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System; using System.IO; using System.Net.Security;
public class QwTdsStream : Stream {
  // Certificate callback for async handshakes: a PowerShell scriptblock can't
  // run on the thread-pool thread that invokes it (no runspace there).
  public static readonly RemoteCertificateValidationCallback AcceptAny = delegate { return true; };
  private readonly Stream inner; private byte[] pkt = new byte[0]; private int pos, len; private byte packetId = 1;
  public QwTdsStream(Stream inner) { this.inner = inner; }
  public override bool CanRead { get { return true; } }
  public override bool CanWrite { get { return true; } }
  public override bool CanSeek { get { return false; } }
  public override long Length { get { throw new NotSupportedException(); } }
  public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
  public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
  public override void SetLength(long value) { throw new NotSupportedException(); }
  public override void Flush() { inner.Flush(); }
  private void Fill(byte[] b, int n) {
    int off = 0;
    while (off < n) { int r = inner.Read(b, off, n - off); if (r <= 0) throw new IOException("connection closed"); off += r; }
  }
  public override int Read(byte[] buffer, int offset, int count) {
    while (pos >= len) {
      byte[] h = new byte[8]; Fill(h, 8);
      if (h[0] != 0x12 && h[0] != 0x04) throw new IOException("not a TDS packet");
      int n = ((h[2] << 8) | h[3]) - 8;
      if (n < 0 || n > 32760) throw new IOException("bad TDS packet length");
      pkt = new byte[n]; Fill(pkt, n); pos = 0; len = n;
    }
    int c = Math.Min(count, len - pos);
    Buffer.BlockCopy(pkt, pos, buffer, offset, c); pos += c;
    return c;
  }
  public override void Write(byte[] buffer, int offset, int count) {
    // PRELOGIN packets are at most 4096 bytes; the last one carries EOM.
    do {
      int c = Math.Min(count, 4088);
      byte[] p = new byte[c + 8];
      p[0] = 0x12; p[1] = (byte)(count - c == 0 ? 1 : 0); p[2] = (byte)((c + 8) >> 8); p[3] = (byte)(c + 8); p[6] = packetId++;
      Buffer.BlockCopy(buffer, offset, p, 8, c);
      inner.Write(p, 0, p.Length);
      offset += c; count -= c;
    } while (count > 0);
    inner.Flush();
  }
}
'@
    return $true
  } catch { return $false }
}

function Open-TdsPrelogin([string]$addr, [int]$port) {
  # PRELOGIN (MS-TDS 2.2.6.5) offering ENCRYPT_OFF: the answer is the server's
  # own setting - ENCRYPT_OFF (supported, not forced), ENCRYPT_REQ (Force
  # Encryption) or ENCRYPT_NOT_SUP. Returns the open connection plus facts.
  $opts = @(
    @(0x00, [byte[]](0x10, 0x00, 0x00, 0x00, 0x00, 0x00)),   # VERSION
    @(0x01, [byte[]](0x00)),                                 # ENCRYPTION = ENCRYPT_OFF
    @(0x02, [byte[]](0x00)),                                 # INSTOPT (default instance)
    @(0x03, [byte[]](0x00, 0x00, 0x00, 0x00)),               # THREADID
    @(0x04, [byte[]](0x00))                                  # MARS off
  )
  $body = New-Buf; $data = New-Buf; $off = 5 * $opts.Count + 1
  foreach ($o in $opts) { Put8 $body $o[0]; Put16 $body ($off + $data.Count); Put16 $body $o[1].Length; $data.AddRange([byte[]]$o[1]) }
  Put8 $body 0xFF; $body.AddRange($data.ToArray())
  $pkt = New-Buf; Put8 $pkt 0x12; Put8 $pkt 0x01; Put16 $pkt ($body.Count + 8); Put16 $pkt 0; Put8 $pkt 1; Put8 $pkt 0; $pkt.AddRange($body.ToArray())
  $c = Open-Probe $addr $port 1500
  $b = $pkt.ToArray(); $c.stream.Write($b, 0, $b.Length); $c.stream.Flush()
  # Response: TDS packet(s) of type 0x04 carrying the PRELOGIN option table.
  $p = New-Buf
  do {
    $h = Read-Exact $c.stream 8
    if ($h[0] -ne 0x04 -and $h[0] -ne 0x12) { $c.client.Close(); throw 'no TDS PRELOGIN response' }
    $n = (([int]$h[2] -shl 8) -bor $h[3]) - 8
    if ($n -lt 0 -or $n -gt 32760) { $c.client.Close(); throw 'bad TDS packet' }
    if ($n -gt 0) { $p.AddRange([byte[]](Read-Exact $c.stream $n)) }
  } while (-not ($h[1] -band 1) -and $p.Count -lt 65536)
  $r = $p.ToArray(); $i = 0; $enc = $null; $ver = $null
  while ($i + 5 -le $r.Length -and $r[$i] -ne 0xFF) {
    $t = $r[$i]; $o = ([int]$r[$i + 1] -shl 8) -bor $r[$i + 2]; $ol = ([int]$r[$i + 3] -shl 8) -bor $r[$i + 4]; $i += 5
    if ($o + $ol -gt $r.Length) { continue }
    if ($t -eq 0x01 -and $ol -ge 1) { $enc = [int]($r[$o] -band 0x0F) }
    if ($t -eq 0x00 -and $ol -ge 4) { $ver = '{0}.{1}.{2}' -f $r[$o], $r[$o + 1], (([int]$r[$o + 2] -shl 8) -bor $r[$o + 3]) }
  }
  if ($null -eq $enc) { $c.client.Close(); throw 'PRELOGIN response without ENCRYPTION' }
  $c.encryption = $(if ($TdsEncryption.ContainsKey($enc)) { $TdsEncryption[$enc] } else { "0x{0:X2}" -f $enc })
  $c.version = $ver
  return $c
}

function Invoke-TdsProbe([string]$addr, [int]$port) {
  $probe = [ordered]@{ kind = 'tls'; ok = $false; startTls = 'tds'; service = 'sqlserver' }
  $certKeys = @('certSubject', 'certSignatureAlgorithm', 'certKeyAlgorithm', 'certKeyBits', 'certNotAfter')
  # 1) TDS 7.x PRELOGIN: the server's ENCRYPTION setting and version.
  $pre = $null; $preErr = $null
  try { $pre = Open-TdsPrelogin $addr $port; $pre.client.Close() } catch { $preErr = "$($_.Exception.Message)" }
  if ($pre) {
    $probe.tdsEncryption = $pre.encryption
    if ($pre.version) { $probe.serverVersion = $pre.version }
  }
  # 2) TDS 8.0 strict: does the port answer a TLS ClientHello directly?
  $strict = $null
  try {
    $c = Open-Probe $addr $port 1500
    $h = Invoke-HelloProbe $c.stream 'localhost' 'tds/8.0'; $c.client.Close()
    if ($h.ok) { $strict = $h }
  } catch { }
  $probe.tdsStrict = [bool]$strict
  # 3) TLS fingerprint: inside TDS 7.x PRELOGIN packets when the server offers
  #    encryption, else over the strict (TDS 8.0) handshake.
  if ($pre -and $pre.encryption -ne 'not_supported') {
    if (-not (Initialize-TdsStream)) {
      $probe.error = 'TDS TLS wrapper unavailable (Add-Type blocked)'
    } else {
      try {
        $c = Open-TdsPrelogin $addr $port
        try { $h = Invoke-HelloProbe ([QwTdsStream]::new($c.stream)) '' } finally { $c.client.Close() }
        if ($h.ok) {
          $probe.tlsVersion = $h.version; $probe.keyExchange = $h.keyExchange; $probe.cipher = $h.suite; $probe.ok = $true
        } else { $probe.error = "TDS TLS: $($h.error)" }
      } catch { $probe.error = "TDS TLS: $($_.Exception.Message)" }
      try {
        $c = Open-TdsPrelogin $addr $port
        try { $s = Get-SslFacts ([QwTdsStream]::new($c.stream)) } finally { $c.client.Close() }
        foreach ($k in $certKeys) { if ($s[$k]) { $probe[$k] = $s[$k] } }
        if (-not $probe.cipher) { $probe.cipher = $s.cipher }
        if (-not $probe.tlsVersion) { $probe.tlsVersion = $s.tlsVersion }
        $probe.ok = $true; $probe.Remove('error')
      } catch { }
    }
  } elseif ($strict) {
    # Strict-only server (Force Strict Encryption): no plaintext PRELOGIN at all.
    if (-not $pre) { $probe.tdsEncryption = 'strict' }
    $probe.tlsVersion = $strict.version; $probe.keyExchange = $strict.keyExchange; $probe.cipher = $strict.suite; $probe.ok = $true
    try {
      $c = Open-Probe $addr $port 1500
      try { $s = Get-SslFacts $c.stream 'tds/8.0' } finally { $c.client.Close() }
      foreach ($k in $certKeys) { if ($s[$k]) { $probe[$k] = $s[$k] } }
    } catch { }
  } elseif ($pre) {
    # ENCRYPT_NOT_SUP and no strict mode: a plaintext TDS endpoint.
    $probe.ok = $true
  } else {
    $probe.error = "no TDS PRELOGIN response ($preErr)"
  }
  if ($strict) { $probe.strict = [ordered]@{ tlsVersion = $strict.version; keyExchange = $strict.keyExchange; cipher = $strict.suite } }
  return $probe
}

function Invoke-ListenerProbe($l) {  $addr = "$($l.address)"
  if ($addr -eq '0.0.0.0' -or $addr -eq '*') { $addr = '127.0.0.1' }
  if ($addr -eq '::') { $addr = $(if (@($l.addresses) -contains '0.0.0.0') { '127.0.0.1' } else { '::1' }) }
  $port = [int]$l.port
  $probe = [ordered]@{ kind = 'none'; ok = $false }
  try {
    if ($port -eq [int]$rdpPort -or $l.process -eq 'TermService') {
      $probe.kind = 'rdp'
      # 1) Will the server accept Standard RDP Security (RC4) at all?
      $c = Open-Probe $addr $port 1500
      $n0 = Invoke-RdpNegotiate $c.stream 0; $c.client.Close()
      $std = ($n0.type -eq 'none') -or ($n0.type -eq 'rsp' -and $n0.value -eq 0)
      # 2) TLS + CredSSP: fingerprint the TLS layer.
      $c = Open-Probe $addr $port 1500
      $n = Invoke-RdpNegotiate $c.stream 11
      if ($n.type -eq 'rsp' -and $n.value -ne 0) {
        $h = Invoke-HelloProbe $c.stream ''; $c.client.Close()
        $c = Open-Probe $addr $port 1500; [void](Invoke-RdpNegotiate $c.stream 11)
        $s = Get-SslFacts $c.stream; foreach ($k in $s.Keys) { $probe[$k] = $s[$k] }
        if ($h.ok) { $probe.tlsVersion = $h.version; $probe.keyExchange = $h.keyExchange; if ($h.suite) { $probe.cipher = $h.suite } }
      }
      $c.client.Close()
      $probe.rdpSecurity = $(if ($std) { 'standard' } elseif ($n.value -band 10) { 'credssp' } else { 'tls' })
      $probe.ok = $true
      return $probe
    }
    # SQL Server: the default instance's 1433, or any port sqlservr listens on
    # (named instances use dynamic ports).
    if ($port -eq 1433 -or $l.process -match '^sqlservr') { return (Invoke-TdsProbe $addr $port) }
    $st = $null
    if ($StartTlsPorts.ContainsKey($port)) { $st = $StartTlsPorts[$port] }
    elseif ($l.process -match '^postgres') { $st = 'postgres' }
    if ($st) {
      # Upgrade-in-band protocols: negotiate the plaintext STARTTLS step, then
      # fingerprint the TLS exactly as for a direct-TLS port.
      $probe.kind = 'tls'; $probe.startTls = $st
      $c = Open-StartTls $addr $port $st
      $h = Invoke-HelloProbe $c.stream ''; $c.client.Close()
      if (-not $h.ok) { $probe.error = $h.error; return $probe }
      $probe.tlsVersion = $h.version; $probe.keyExchange = $h.keyExchange; $probe.cipher = $h.suite
      try {
        $c = Open-StartTls $addr $port $st
        $s = Get-SslFacts $c.stream; $c.client.Close()
        foreach ($k in @('certSubject', 'certSignatureAlgorithm', 'certKeyAlgorithm', 'certKeyBits', 'certNotAfter')) { if ($s[$k]) { $probe[$k] = $s[$k] } }
        if (-not $probe.cipher) { $probe.cipher = $s.cipher }
      } catch { }
      $probe.ok = $true
      return $probe
    }
    # Generic: does the server talk first (SSH / SMTP / FTP banner)?
    $c = Open-Probe $addr $port 1500
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $c.stream.DataAvailable -and $sw.ElapsedMilliseconds -lt 400) { Start-Sleep -Milliseconds 40 }
    if ($c.stream.DataAvailable) {
      $buf = New-Object byte[] 256; $n = $c.stream.Read($buf, 0, 256); $c.client.Close()
      $banner = (([Text.Encoding]::ASCII.GetString($buf, 0, $n) -split "`r?`n")[0] -replace '[^\x20-\x7E]', '').Trim()
      if ($banner -like 'SSH-*') { $probe.kind = 'ssh'; $probe.banner = $banner; $probe.ok = $true }
      else { $probe.kind = 'plaintext'; $probe.banner = $banner.Substring(0, [Math]::Min(80, $banner.Length)) }
      return $probe
    }
    $h = $null; $hErr = $null
    try { $h = Invoke-HelloProbe $c.stream 'localhost' } catch {
      $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
      $hErr = "$($ex.Message)".Split("`n")[0]
    } finally { $c.client.Close() }
    if (-not $h -or -not $h.ok) {
      # Silent, and not TLS: SQL Server on a non-default port, or behind a port
      # proxy (docker-proxy, wslrelay) that hides the sqlservr process name.
      $isTds = $false
      try { $t = Open-TdsPrelogin $addr $port; $t.client.Close(); $isTds = $true } catch { }
      if ($isTds) { return (Invoke-TdsProbe $addr $port) }
      $probe.error = $(if ($h) { $h.error } else { $hErr }); return $probe
    }
    # SQL Server 2022+ also accepts TLS first (TDS 8.0), so a successful
    # direct handshake does not rule SQL Server out on an unrecognised port:
    # confirm with a plaintext PRELOGIN, which anything but TDS rejects.
    $isTds = $false
    try { $t = Open-TdsPrelogin $addr $port; $t.client.Close(); $isTds = $true } catch { }
    if ($isTds) { return (Invoke-TdsProbe $addr $port) }
    $probe.kind = 'tls'; $probe.ok = $true
    $probe.tlsVersion = $h.version; $probe.keyExchange = $h.keyExchange; $probe.cipher = $h.suite
    try {
      $c = Open-Probe $addr $port 1500
      $s = Get-SslFacts $c.stream; $c.client.Close()
      foreach ($k in @('certSubject', 'certSignatureAlgorithm', 'certKeyAlgorithm', 'certKeyBits', 'certNotAfter')) { if ($s[$k]) { $probe[$k] = $s[$k] } }
      if (-not $probe.cipher) { $probe.cipher = $s.cipher }
    } catch { }
  } catch {
    $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
    $probe.error = "$($ex.Message)".Split("`n")[0]
  }
  return $probe
}

# Ports whose protocol neither starts with TLS nor upgrades to it (RPC, SMB,
# Kerberos, DNS, WinRM-HTTP) - nothing to fingerprint.
$skipPorts = @(53, 88, 111, 135, 139, 445, 464, 593, 5040, 5357, 5985, 47001)
$rpcProcs = @('lsass', 'wininit', 'services', 'spoolsv', 'svchost', 'dfsrs', 'ismserv', 'dns')

# ---------------------------------------------------------- containers ------
$engines = New-Object System.Collections.Generic.List[object]
$items = New-Object System.Collections.Generic.List[object]
$portToContainer = @{}

function Get-EnvRuntimes([string[]]$envs) {
  # Official images advertise their runtime versions in ENV.
  $map = @{ OPENSSL_VERSION = 'openssl'; JAVA_VERSION = 'java'; NODE_VERSION = 'node'; PYTHON_VERSION = 'python'; GOLANG_VERSION = 'go'; GO_VERSION = 'go'; DOTNET_VERSION = 'dotnet'; ASPNET_VERSION = 'dotnet'; RUBY_VERSION = 'ruby'; PHP_VERSION = 'php' }
  $out = @()
  foreach ($e in $envs) {
    $kv = "$e" -split '=', 2
    if ($kv.Count -eq 2 -and $map.ContainsKey($kv[0]) -and $kv[1]) {
      $out += [ordered]@{ name = $map[$kv[0]]; version = $kv[1]; source = 'image-env' }
    }
  }
  return $out
}

# Read-only version probe run inside Linux containers / WSL distros. Contains
# no double quotes on purpose: Windows PowerShell 5.1 does not escape them when
# passing arguments to native executables.
$probeScript = "echo '== openssl'; openssl version 2>&1 | head -1; echo '== node'; node -p process.versions.openssl 2>&1 | head -1; echo '== python'; python3 -c 'import ssl;print(ssl.OPENSSL_VERSION)' 2>&1 | head -1; echo '== java'; java -version 2>&1 | head -1; echo '== go'; go version 2>&1 | head -1; echo '== libs'; ls /usr/lib/*/libssl.so.* /lib/*/libssl.so.* /usr/lib/libssl.so.* /lib/libssl.so.* 2>/dev/null | head -5"

function Convert-ExecOutput([string[]]$lines) {
  $rts = @(); $cur = ''
  foreach ($ln in $lines) {
    if ($ln -like '== *') { $cur = $ln.Substring(3).Trim(); continue }
    if (-not $ln -or $ln -match 'not found|No such file|command not found|executable file') { continue }
    switch ($cur) {
      'openssl' { if ($ln -match '^(OpenSSL|LibreSSL)\s+(\S+)') { $rts += [ordered]@{ name = $Matches[1].ToLower(); version = $Matches[2]; source = 'exec' } } }
      'node' { if ($ln -match '^\d+\.\d+') { $rts += [ordered]@{ name = 'node'; tlsLibrary = "OpenSSL $ln"; source = 'exec' } } }
      'python' { if ($ln -match '(OpenSSL|LibreSSL)\s+\S+') { $rts += [ordered]@{ name = 'python'; tlsLibrary = $Matches[0]; source = 'exec' } } }
      'java' { if ($ln -match 'version "([^"]+)"') { $rts += [ordered]@{ name = 'java'; version = $Matches[1]; source = 'exec' } } }
      'go' { if ($ln -match 'go(\d+\.\d+(\.\d+)?)') { $rts += [ordered]@{ name = 'go'; version = $Matches[1]; source = 'exec' } } }
      'libs' { if ($ln -match 'libssl\.so\.(1\.0|1\.1|3)') { if (-not ($rts | Where-Object { $_.name -eq 'openssl' })) { $rts += [ordered]@{ name = 'openssl'; version = $(if ($Matches[1] -eq '3') { $null } else { $Matches[1] }); path = $ln; source = 'exec' } } } }
    }
  }
  return $rts
}

if (Test-Cmd 'docker') {
  $info = $null
  try { $info = (Invoke-Native 'docker' @('info', '--format', '{{json .}}') | Select-Object -First 1) | ConvertFrom-Json } catch { }
  if ($info -and $info.ServerVersion) {
    $remote = $null; $remoteTls = $null
    $dj = Join-Path $env:ProgramData 'docker\config\daemon.json'
    if (Test-Path $dj) {
      try {
        $d = Get-Content $dj -Raw | ConvertFrom-Json
        $tcp = @($d.hosts) | Where-Object { "$_" -like 'tcp://*' } | Select-Object -First 1
        if ($tcp) { $remote = "$tcp"; $remoteTls = [bool]($d.tlsverify -or $d.tls) }
      } catch { }
    }
    foreach ($ds in @((Join-Path $env:APPDATA 'Docker\settings-store.json'), (Join-Path $env:APPDATA 'Docker\settings.json'))) {
      if (-not $remote -and (Test-Path $ds)) {
        try { $s = Get-Content $ds -Raw | ConvertFrom-Json; if ($s.exposeDockerAPIOnTCP2375 -or $s.ExposeDockerAPIOnTCP2375) { $remote = 'tcp://localhost:2375'; $remoteTls = $false } } catch { }
      }
    }
    $engines.Add([ordered]@{ name = 'docker'; version = "$($info.ServerVersion)"; osType = "$($info.OSType)"; isolation = "$($info.Isolation)"; remoteApi = $remote; remoteApiTls = $remoteTls })
    $ps = Invoke-Native 'docker' @('ps', '--no-trunc', '--format', '{{json .}}') | Select-Object -First 50
    foreach ($line in $ps) {
      try { $ct = $line | ConvertFrom-Json } catch { continue }
      if (-not $ct.ID) { continue }
      $name = "$($ct.Names)"
      $rts = @()
      try {
        $envs = (Invoke-Native 'docker' @('image', 'inspect', "$($ct.Image)", '--format', '{{json .Config.Env}}') | Select-Object -First 1) | ConvertFrom-Json
        $rts = @(Get-EnvRuntimes @($envs))
      } catch { }
      if ($Mode -eq 'active' -and $ExecInside -and "$($info.OSType)" -eq 'linux') {
        $out = Invoke-Native 'docker' @('exec', "$($ct.ID)", 'sh', '-c', $probeScript)
        $ex = @(Convert-ExecOutput $out)
        if ($ex.Count -gt 0) { $rts = @($ex) + @($rts | Where-Object { $n = $_.name; -not ($ex | Where-Object { $_.name -eq $n }) }) }
      }
      $items.Add([ordered]@{ name = $name; image = "$($ct.Image)"; engine = 'docker'; ports = "$($ct.Ports)"; state = "$($ct.State)"; runtimes = @($rts) })
      foreach ($m in [regex]::Matches("$($ct.Ports)", ':(\d+)->')) { $portToContainer[[int]$m.Groups[1].Value] = $name }
    }
  }
}

if (Test-Cmd 'crictl') {
  try {
    $v = (Invoke-Native 'crictl' @('version') | Where-Object { $_ -match 'RuntimeVersion' } | Select-Object -First 1) -replace '.*RuntimeVersion:\s*', ''
    $engines.Add([ordered]@{ name = 'containerd'; version = "$v"; osType = 'windows' })
    $j = (Invoke-Native 'crictl' @('ps', '-o', 'json')) -join "`n" | ConvertFrom-Json
    foreach ($ct in @($j.containers) | Select-Object -First 50) {
      $items.Add([ordered]@{ name = "$($ct.metadata.name)"; image = "$($ct.image.image)"; engine = 'containerd'; state = "$($ct.state)"; runtimes = @() })
    }
  } catch { }
}

if (Test-Cmd 'podman') {
  try {
    $pv = ((Invoke-Native 'podman' @('version', '--format', '{{.Client.Version}}')) | Select-Object -First 1)
    $j = (Invoke-Native 'podman' @('ps', '--format', 'json')) -join "`n" | ConvertFrom-Json
    $engines.Add([ordered]@{ name = 'podman'; version = "$pv"; osType = 'linux' })
    foreach ($ct in @($j) | Select-Object -First 50) {
      $items.Add([ordered]@{ name = "$(@($ct.Names)[0])"; image = "$($ct.Image)"; engine = 'podman'; state = "$($ct.State)"; runtimes = @() })
    }
  } catch { }
}

if (Test-Cmd 'wsl.exe') {
  $prevEnc = [Console]::OutputEncoding
  try {
    [Console]::OutputEncoding = [Text.Encoding]::Unicode
    $lines = Invoke-Native 'wsl.exe' @('-l', '-v') | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ }
    [Console]::OutputEncoding = $prevEnc
    $distros = @($lines | Select-Object -Skip 1 | ForEach-Object {
      $parts = ($_ -replace '^\*\s*', '') -split '\s+'
      if ($parts.Count -ge 3) { [ordered]@{ name = $parts[0]; state = $parts[1]; version = $parts[2] } }
    })
    if ($distros.Count -gt 0) {
      $engines.Add([ordered]@{ name = 'wsl'; version = $null; osType = 'linux' })
      foreach ($d in $distros) {
        if ($d.name -like 'docker-desktop*') { continue }
        $rts = @()
        if ($Mode -eq 'active' -and $ExecInside -and $d.state -eq 'Running') {
          $rts = @(Convert-ExecOutput (Invoke-Native 'wsl.exe' @('-d', $d.name, '-e', 'sh', '-c', $probeScript)))
        }
        $items.Add([ordered]@{ name = $d.name; image = "WSL$($d.version) distro"; engine = 'wsl'; state = $d.state; runtimes = $rts })
      }
    }
  } catch { } finally { [Console]::OutputEncoding = $prevEnc }
}
if ($engines.Count -gt 0 -or $items.Count -gt 0) { $report.containers = [ordered]@{ engines = $engines.ToArray(); items = $items.ToArray() } }

# ---------------------------------------------- listeners: annotate + probe --
$listeners = New-Object System.Collections.Generic.List[object]
$probed = 0
foreach ($port in ($listen.Keys | Sort-Object)) {
  $l = $listen[$port]
  if ($portToContainer.ContainsKey($port)) { $l.container = $portToContainer[$port] }
  if ($Mode -eq 'active' -and $langMode -eq 'FullLanguage' -and $probed -lt $MaxProbes) {
    $skip = ($skipPorts -contains $port) -or ($port -ge 49152 -and $rpcProcs -contains $l.process)
    if (-not $skip) { $l.probe = Invoke-ListenerProbe $l; $probed++ }
  }
  $l.Remove('addresses')
  $listeners.Add($l)
}
$report.listeners = $listeners.ToArray()

# ------------------------------------------------------------ runtimes ------
$runtimes = New-Object System.Collections.Generic.List[object]
function Add-Runtime($h) { if ($h) { $runtimes.Add($h) } }

if (Test-Cmd 'openssl') {
  $v = Invoke-Native 'openssl' @('version') | Select-Object -First 1
  if ($v -match '^(OpenSSL|LibreSSL)\s+(\S+)') { Add-Runtime ([ordered]@{ name = $Matches[1].ToLower(); version = $Matches[2]; path = (Get-Command openssl).Source; source = 'path' }) }
}
if (-not $SkipBundled) {
  # Applications that ship their own OpenSSL - the long tail of stale libcrypto.
  $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:SystemDrive 'ProgramData\chocolatey'), (Join-Path $env:SystemDrive 'tools')) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
  $found = 0
  foreach ($root in $roots) {
    $hits = Invoke-Native 'cmd.exe' @('/d', '/c', "dir /s /b /a-d `"$root\libcrypto*.dll`" `"$root\libeay32.dll`" 2>nul")
    foreach ($h in $hits) {
      if ($found -ge 100 -or -not (Test-Path -LiteralPath $h)) { continue }
      $fi = Get-Item -LiteralPath $h
      $ver = "$($fi.VersionInfo.ProductVersion)".Trim()
      if (-not $ver -or $ver -notmatch '^\d') {
        $ver = if ($fi.Name -match 'libeay32') { '1.0.2' } elseif ($fi.Name -match '1_1') { '1.1.1' } else { $null }
      }
      Add-Runtime ([ordered]@{ name = 'openssl'; version = $ver; path = $h; source = 'bundled' }); $found++
    }
  }
}

# .NET (Core / 5+): runtime folders, no execution needed.
$netRoots = @((Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.NETCore.App'))
if (Test-Cmd 'dotnet') { $netRoots += (Join-Path (Split-Path (Get-Command dotnet).Source) 'shared\Microsoft.NETCore.App') }
$netSeen = @{}
foreach ($r in ($netRoots | Select-Object -Unique)) {
  Get-ChildItem $r -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    if (-not $netSeen.ContainsKey($_.Name)) { $netSeen[$_.Name] = 1; Add-Runtime ([ordered]@{ name = 'dotnet'; version = $_.Name; path = $_.FullName; source = 'path' }) }
  }
}
$ndp = Get-Reg 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'
if ($ndp) {
  $fx = if ($ndp -ge 533320) { '4.8.1' } elseif ($ndp -ge 528040) { '4.8' } elseif ($ndp -ge 461808) { '4.7.2' } elseif ($ndp -ge 461308) { '4.7.1' } elseif ($ndp -ge 460798) { '4.7' } else { '4.6' }
  Add-Runtime ([ordered]@{ name = 'dotnet-framework'; version = $fx; source = 'registry' })
}

# Java: every JDK/JRE install's `release` file (Oracle, Adoptium, Microsoft, Zulu, Corretto ...).
$javaSeen = @{}
$javaDirs = @()
foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
  $javaDirs += @(Get-ChildItem -Path (Join-Path $pf '*\*\release') -File -ErrorAction SilentlyContinue)
}
if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME 'release'))) { $javaDirs += Get-Item (Join-Path $env:JAVA_HOME 'release') }
foreach ($rf in $javaDirs) {
  $line = Get-Content $rf.FullName -ErrorAction SilentlyContinue | Where-Object { $_ -match '^JAVA_VERSION=' } | Select-Object -First 1
  if ($line) {
    $jv = ($line -replace '^JAVA_VERSION=', '').Trim('"')
    $dir = $rf.DirectoryName
    if (-not $javaSeen.ContainsKey($dir)) { $javaSeen[$dir] = 1; Add-Runtime ([ordered]@{ name = 'java'; version = $jv; path = $dir; source = 'path' }) }
  }
}

if (Test-Cmd 'node') {
  $o = Invoke-Native 'node' @('-p', "process.version+' '+process.versions.openssl") | Select-Object -First 1
  if ($o -match '^v?(\S+)\s+(\S+)') { Add-Runtime ([ordered]@{ name = 'node'; version = $Matches[1]; tlsLibrary = "OpenSSL $($Matches[2])"; path = (Get-Command node).Source; source = 'path' }) }
}
foreach ($py in @('python', 'python3', 'py')) {
  $cmd = Get-Command $py -ErrorAction SilentlyContinue
  if (-not $cmd -or $cmd.Source -match 'WindowsApps') { continue }
  $o = Invoke-Native $cmd.Source @('-c', 'import ssl,sys;print(sys.version.split()[0]);print(ssl.OPENSSL_VERSION)')
  if ($o.Count -ge 2 -and $o[0] -match '^\d') { Add-Runtime ([ordered]@{ name = 'python'; version = $o[0]; tlsLibrary = $o[1]; path = $cmd.Source; source = 'path' }); break }
}
$goVer = $null
$gv = Join-Path $env:ProgramFiles 'Go\VERSION'
if (Test-Path $gv) { $goVer = (Get-Content $gv -TotalCount 1) }
elseif (Test-Cmd 'go') { $goVer = ((Invoke-Native 'go' @('version') | Select-Object -First 1) -replace '^go version\s+', '' -split '\s')[0] }
if ($goVer) { Add-Runtime ([ordered]@{ name = 'go'; version = "$goVer"; source = 'path' }) }
$report.runtimes = $runtimes.ToArray()

# ------------------------------------------ hardware facts (upgrade engine) --
# Local reads only (CIM / registry / CPU feature queries) - no network traffic.
# Feeds the gateway's hardware upgrade engine: can this device's crypto be fixed
# in software, or is it fixed in silicon / firmware? Unknown values are null.

# .NET hardware-intrinsic flags (PowerShell 7+ only; any OS). x86: AES-NI,
# PCLMULQDQ, AVX2, AVX-512F, and VAES / VPCLMULQDQ where the runtime exposes
# them (.NET 9+: Aes.V256 / Pclmulqdq.V256). Arm64: AES (+PMULL, which .NET
# folds into its Aes class), SHA-1, SHA-256. Returns $true if it ran.
function Set-QwIntrinsicFlags($ext, [string]$arch) {
  if ($PSVersionTable.PSVersion.Major -lt 7) { return $false }
  try {
    if ($arch -like 'x86*') {
      $ext.aes = [System.Runtime.Intrinsics.X86.Aes]::IsSupported
      $ext.pclmulqdq = [System.Runtime.Intrinsics.X86.Pclmulqdq]::IsSupported
      $ext.avx2 = [System.Runtime.Intrinsics.X86.Avx2]::IsSupported
      try { $ext.avx512f = [System.Runtime.Intrinsics.X86.Avx512F]::IsSupported } catch { }
      $v = 'System.Runtime.Intrinsics.X86.Aes+V256' -as [type]; if ($v) { $ext.vaes = [bool]$v::IsSupported }
      $v = 'System.Runtime.Intrinsics.X86.Pclmulqdq+V256' -as [type]; if ($v) { $ext.vpclmulqdq = [bool]$v::IsSupported }
    } elseif ($arch -like 'arm*') {
      $ext.arm_aes = [System.Runtime.Intrinsics.Arm.Aes]::IsSupported
      $ext.arm_pmull = $ext.arm_aes
      $ext.arm_sha1 = [System.Runtime.Intrinsics.Arm.Sha1]::IsSupported
      $ext.arm_sha2 = [System.Runtime.Intrinsics.Arm.Sha256]::IsSupported
    }
    return $true
  } catch { return $false }
}

# PowerShell 7 on Linux / macOS has no CIM: read the same facts from procfs /
# sysfs (Linux) or sysctl (macOS). The POSIX agent (qw-agent.sh) is the
# supported agent there; this keeps the PowerShell agent's hardware section
# truthful when it is run under pwsh off Windows.
function Get-QwHardwareFactsUnix {
  $hw = [ordered]@{}
  $osArch = "$([Runtime.InteropServices.RuntimeInformation]::OSArchitecture)"
  $arch = switch ($osArch) { 'X64' { 'x86_64' } 'Arm64' { 'arm64' } 'X86' { 'x86' } 'Arm' { 'arm' } default { $osArch.ToLower() } }
  $ext = [ordered]@{ aes = $null; pclmulqdq = $null; sha = $null; vaes = $null; vpclmulqdq = $null; avx2 = $null; avx512f = $null; sse42 = $null; arm_aes = $null; arm_pmull = $null; arm_sha1 = $null; arm_sha2 = $null; arm_sha3 = $null }
  $src = New-Object System.Collections.Generic.List[string]
  $vendor = $null; $model = $null; $flags = $null
  function Read-Sysfs([string]$p) { try { if (Test-Path -LiteralPath $p) { return "$(Get-Content -LiteralPath $p -Raw -ErrorAction Stop)".Trim() } } catch { }; return $null }
  function Read-Sysctl([string]$k) { try { $o = & sysctl -n $k 2>$null; if ($LASTEXITCODE -eq 0 -and $o) { return "$o".Trim() } } catch { }; return $null }
  if ($IsLinux) {
    $cpuinfo = @(Get-Content /proc/cpuinfo -ErrorAction SilentlyContinue)
    function Get-CpuField([string]$name) { $l = $cpuinfo | Where-Object { $_ -match "^$name\s*:" } | Select-Object -First 1; if ($l) { return ($l -split ':', 2)[1].Trim() }; return $null }
    $model = Get-CpuField 'model name'
    $vendor = Get-CpuField 'vendor_id'
    if (-not $vendor) {
      # Arm: MIDR implementer code.
      $impl = Get-CpuField 'CPU implementer'
      $vendor = switch ($impl) { '0x41' { 'ARM' } '0x42' { 'Broadcom' } '0x43' { 'Cavium' } '0x46' { 'Fujitsu' } '0x48' { 'HiSilicon' } '0x4e' { 'NVIDIA' } '0x50' { 'Ampere (APM)' } '0x51' { 'Qualcomm' } '0x61' { 'Apple' } '0xc0' { 'Ampere' } default { $impl } }
    }
    if (-not $model -and (Get-Command lscpu -ErrorAction SilentlyContinue)) {
      $l = & lscpu 2>$null | Where-Object { $_ -match '^Model name\s*:' } | Select-Object -First 1
      if ($l) { $model = ($l -split ':', 2)[1].Trim() }
    }
    $flags = Get-CpuField 'flags'; if (-not $flags) { $flags = Get-CpuField 'Features' }
    if ($flags) { $src.Add('/proc/cpuinfo') }
    $mt = Get-Content /proc/meminfo -ErrorAction SilentlyContinue | Where-Object { $_ -match '^MemTotal:\s+(\d+)' } | Select-Object -First 1
    if ($mt -match '^MemTotal:\s+(\d+)') { $hw.memory = [ordered]@{ totalGiB = [math]::Round([double]$Matches[1] / 1MB, 2) } }
    $dmi = '/sys/class/dmi/id'
    $hw.system = [ordered]@{ manufacturer = (Read-Sysfs "$dmi/sys_vendor"); model = (Read-Sysfs "$dmi/product_name"); family = (Read-Sysfs "$dmi/product_family") }
    $bd = Read-Sysfs "$dmi/bios_date"; $rd = $null
    if ($bd -match '^(\d\d)/(\d\d)/(\d{4})$') { $rd = "$($Matches[3])-$($Matches[1])-$($Matches[2])" }
    $hw.firmware = [ordered]@{
      type        = $(if (Test-Path /sys/firmware/efi) { 'UEFI' } elseif (Read-Sysfs "$dmi/bios_vendor") { 'Legacy' } else { $null })
      vendor      = (Read-Sysfs "$dmi/bios_vendor")
      version     = (Read-Sysfs "$dmi/bios_version")
      releaseDate = $rd
    }
    if (Test-Path /sys/class/tpm/tpm0) {
      $maj = Read-Sysfs /sys/class/tpm/tpm0/tpm_version_major
      $hw.tpm = [ordered]@{ present = $true; specFamily = $(if ($maj) { "$maj.0" } else { $null }) }
    }
  } elseif ($IsMacOS) {
    $model = Read-Sysctl 'machdep.cpu.brand_string'
    $vendor = Read-Sysctl 'machdep.cpu.vendor'
    if (-not $vendor -and $arch -eq 'arm64') { $vendor = 'Apple' }
    $memB = Read-Sysctl 'hw.memsize'; if ($memB) { $hw.memory = [ordered]@{ totalGiB = [math]::Round([double]$memB / 1GB, 2) } }
    $hw.system = [ordered]@{ manufacturer = 'Apple'; model = (Read-Sysctl 'hw.model'); family = $null }
    if ($arch -eq 'arm64') {
      $f = New-Object System.Collections.Generic.List[string]
      foreach ($ft in 'AES', 'PMULL', 'SHA1', 'SHA256', 'SHA3', 'SHA512') { if ((Read-Sysctl "hw.optional.arm.FEAT_$ft") -eq '1') { $f.Add($ft.ToLower()) } }
      $flags = $f -join ' '; if ($f.Count) { $src.Add('sysctl hw.optional.arm') }
    } else {
      $flags = ("$(Read-Sysctl 'machdep.cpu.features') $(Read-Sysctl 'machdep.cpu.leaf7_features')").ToLower()
      if ($flags.Trim()) { $src.Add('sysctl machdep.cpu') }
    }
  }
  if ($flags) {
    $fl = " $($flags.ToLower()) "
    $has = { param([string[]]$names) foreach ($n in $names) { if ($fl.Contains(" $n ")) { return $true } }; return $false }
    if ($arch -like 'x86*') {
      $ext.aes = & $has 'aes'; $ext.pclmulqdq = & $has 'pclmulqdq'; $ext.sha = & $has 'sha_ni', 'sha'
      $ext.vaes = & $has 'vaes'; $ext.vpclmulqdq = & $has 'vpclmulqdq'; $ext.avx2 = & $has 'avx2'
      $ext.avx512f = & $has 'avx512f'; $ext.sse42 = & $has 'sse4_2', 'sse4.2'
    } elseif ($arch -like 'arm*') {
      $ext.arm_aes = & $has 'aes'; $ext.arm_pmull = & $has 'pmull'; $ext.arm_sha1 = & $has 'sha1'
      $ext.arm_sha2 = & $has 'sha2', 'sha256'; $ext.arm_sha3 = & $has 'sha3'
    }
  }
  if (Set-QwIntrinsicFlags $ext $arch) { $src.Add('.NET intrinsics') }
  $hw.cpu = [ordered]@{
    arch              = $arch
    vendor            = $vendor
    model             = $model
    logicalProcessors = [Environment]::ProcessorCount
    extensions        = $ext
    extensionsSource  = ($src -join ', ')
  }
  return $hw
}

function Get-QwHardwareFacts {
  if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) { return (Get-QwHardwareFactsUnix) }
  $hw = [ordered]@{}
  try {
    $csys = Get-CimInstance Win32_ComputerSystem
    $encl = @(Get-CimInstance Win32_SystemEnclosure) | Select-Object -First 1
    $hw.system = [ordered]@{
      manufacturer = "$($csys.Manufacturer)".Trim()
      model        = "$($csys.Model)".Trim()
      family       = "$($csys.SystemFamily)".Trim()
      sku          = "$($csys.SystemSKUNumber)".Trim()
      chassisTypes = @($encl.ChassisTypes | ForEach-Object { [int]$_ })
    }
    if ($csys.TotalPhysicalMemory) { $hw.memory = [ordered]@{ totalGiB = [math]::Round([double]$csys.TotalPhysicalMemory / 1GB, 2) } }
  } catch { }

  # CPU model and crypto extensions. Windows exposes SSE4.2/AVX/AVX2/AVX-512F
  # and the Armv8 crypto extension through IsProcessorFeaturePresent; AES-NI,
  # PCLMULQDQ and the Arm SHA flags come from .NET hardware intrinsics, which
  # only PowerShell 7+ has - on Windows PowerShell 5.1 they stay null (unknown).
  try {
    $procs = @(Get-CimInstance Win32_Processor)
    $p = $procs | Select-Object -First 1
    $arch = switch ([int]$p.Architecture) { 0 { 'x86' } 5 { 'arm' } 9 { 'x86_64' } 12 { 'arm64' } default { "$($p.Architecture)" } }
    $ext = [ordered]@{ aes = $null; pclmulqdq = $null; sha = $null; vaes = $null; vpclmulqdq = $null; avx2 = $null; avx512f = $null; sse42 = $null; arm_aes = $null; arm_pmull = $null; arm_sha1 = $null; arm_sha2 = $null; arm_sha3 = $null }
    $src = New-Object System.Collections.Generic.List[string]
    if ($langMode -eq 'FullLanguage') {
      try {
        if (-not ('QwCpuFeature' -as [type])) {
          Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Runtime.InteropServices;
public static class QwCpuFeature {
  [DllImport("kernel32.dll")] static extern bool IsProcessorFeaturePresent(uint feature);
  public static bool Has(uint f) { return IsProcessorFeaturePresent(f); }
}
'@
        }
        if ($arch -like 'x86*') {
          $ext.sse42 = [QwCpuFeature]::Has(38); $ext.avx2 = [QwCpuFeature]::Has(40); $ext.avx512f = [QwCpuFeature]::Has(41)
        } elseif ($arch -like 'arm*') {
          # PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE covers AES, PMULL, SHA1 and SHA2.
          $c = [QwCpuFeature]::Has(30); $ext.arm_aes = $c; $ext.arm_pmull = $c; $ext.arm_sha1 = $c; $ext.arm_sha2 = $c
        }
        $src.Add('IsProcessorFeaturePresent')
      } catch { }
      if (Set-QwIntrinsicFlags $ext $arch) { $src.Add('.NET intrinsics') }
    }
    $hw.cpu = [ordered]@{
      arch              = $arch
      vendor            = "$($p.Manufacturer)".Trim()
      model             = "$($p.Name)".Trim()
      sockets           = $procs.Count
      cores             = [int](($procs | Measure-Object -Property NumberOfCores -Sum).Sum)
      logicalProcessors = [int](($procs | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum)
      extensions        = $ext
      extensionsSource  = ($src -join ', ')
    }
  } catch { }

  # Platform firmware (SMBIOS) and boot mode. firmware_type is set by Windows
  # 8+ to 'UEFI' or 'Legacy'.
  try {
    $bios = @(Get-CimInstance Win32_BIOS) | Select-Object -First 1
    $rd = $null; if ($bios.ReleaseDate) { try { $rd = ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } catch { } }
    $hw.firmware = [ordered]@{
      type          = $(if ($env:firmware_type) { "$env:firmware_type" } else { $null })
      vendor        = "$($bios.Manufacturer)".Trim()
      version       = "$($bios.SMBIOSBIOSVersion)".Trim()
      releaseDate   = $rd
      smbiosVersion = $(if ($null -ne $bios.SMBIOSMajorVersion) { "$($bios.SMBIOSMajorVersion).$($bios.SMBIOSMinorVersion)" } else { $null })
    }
  } catch { }

  # TPM identity, firmware and spec level (needs elevation, like Get-Tpm).
  try {
    $wt = Get-CimInstance -Namespace 'root/cimv2/security/microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
    if ($wt) {
      $sv = @("$($wt.SpecVersion)" -split ',' | ForEach-Object { $_.Trim() })
      $hw.tpm = [ordered]@{
        manufacturer    = "$($wt.ManufacturerIdTxt)".Trim()
        manufacturerId  = $wt.ManufacturerId
        firmwareVersion = "$($wt.ManufacturerVersion)".Trim()
        specFamily      = $(if ($sv.Count -gt 0) { $sv[0] } else { $null })
        specLevel       = $(if ($sv.Count -gt 1) { $sv[1] } else { $null })
        specRevision    = $(if ($sv.Count -gt 2) { $sv[2] } else { $null })
      }
    }
  } catch { }

  # Smart-card readers / inserted cards (PIV tokens carry RSA/ECC keys on-card).
  try {
    $pnp = @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SmartCardReader' OR PNPClass='SmartCard'" -ErrorAction Stop)
    $hw.securityDevices = [ordered]@{
      smartcardReaders = @($pnp | Where-Object { $_.PNPClass -eq 'SmartCardReader' }).Count
      smartcards       = @($pnp | Where-Object { $_.PNPClass -eq 'SmartCard' }).Count
    }
  } catch { }

  # FPGAs (PCI functions from FPGA vendors: AMD/Xilinx 10EE, Intel/Altera 1172,
  # Lattice 1204, Microchip/Actel 11AA) and PCI encryption controllers
  # (class 0x10). Bitstream security cannot be read from the host; it is
  # declared per device in the gateway.
  try {
    $pci = @(Get-CimInstance Win32_PnPEntity -Filter "PNPDeviceID LIKE 'PCI\\%'" -ErrorAction Stop)
    $fpga = New-Object System.Collections.Generic.List[object]
    $cryptoPci = 0
    foreach ($d in $pci) {
      $id = "$($d.PNPDeviceID)"
      if ($id -match 'VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') {
        $ven = $Matches[1].ToLower(); $dev = $Matches[2].ToLower()
        if (@('10ee', '1172', '1204', '11aa') -contains $ven) {
          $fpga.Add([ordered]@{ source = 'pci'; vendorId = "0x$ven"; deviceId = "0x$dev"; name = "$($d.Name)".Trim() })
        }
      }
      if ((@($d.CompatibleID) -join ' ') -match 'PCI\\CC_10') { $cryptoPci++ }
    }
    $hw.fpga = [ordered]@{ devices = $fpga.ToArray() }
    $hw.cryptoAccelerators = [ordered]@{ pciEncryptionControllers = $cryptoPci }
  } catch { }
  return $hw
}
$report.hardware = Get-QwHardwareFacts

$report.warnings = $warnings.ToArray()

# ------------------------------------------------------------------ report --
$json = $report | ConvertTo-Json -Depth 10
if ($OutFile) { [IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding($false))) }
if ($DryRun) { Write-Output $json; return }

Write-Host "QuantaWatch agent $AgentVersion - $($report.hostname) ($($report.os)), $Mode mode"
Write-Host ("  {0} listeners ({1} probed), {2} certificates, {3} runtimes, {4} containers" -f $listeners.Count, $probed, $certs.Count, $runtimes.Count, $items.Count)
foreach ($w in $warnings) { Write-Host "  note: $w" }

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$irmArgs = @{
  Method      = 'Post'
  Uri         = "$($QwUrl.TrimEnd('/'))/api/endpoints/report"
  ContentType = 'application/json; charset=utf-8'
  Headers     = @{ 'X-QW-Agent-Token' = $QwToken }
  Body        = [Text.Encoding]::UTF8.GetBytes($json)
}
if ($Insecure) {
  if ($PSVersionTable.PSVersion.Major -ge 6) { $irmArgs.SkipCertificateCheck = $true }
  else { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
}
try {
  $resp = Invoke-RestMethod @irmArgs -ErrorAction Stop
  Write-Host "  -> reported to $QwUrl : posture $($resp.pqcStatus), $($resp.components) components, $($resp.findings) findings"
} catch {
  Write-Error -ErrorAction Continue "report failed: $($_.Exception.Message)"
  if ($QwIsFile) { exit 3 } else { return }
}
}
