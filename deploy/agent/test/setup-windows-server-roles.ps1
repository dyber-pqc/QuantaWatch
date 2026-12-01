# CI only: turn a GitHub-hosted Windows Server Datacenter runner into a
# realistic server so the host agent is exercised against real roles - IIS with
# an HTTPS binding (SChannel server), an AD CS root CA, a DNSSEC-signed zone and
# a running Windows container. Never run this on a machine you care about.
#
# Writes the roles that came up to $env:QW_EXPECT (JSON) so the validator only
# asserts on what this runner image actually supports. Setup failures are
# reported as warnings; agent failures are what fail the build.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$expect = [ordered]@{ iis = $false; adcs = $false; dnssec = $false; docker = $false }
function Note([string]$m) { Write-Host "::notice::$m" }
function Warn([string]$m) { Write-Host "::warning::$m" }

# IIS + an HTTPS binding served by HTTP.sys / SChannel.
try {
  Install-WindowsFeature Web-Server -IncludeManagementTools | Out-Null
  $cert = New-SelfSignedCertificate -DnsName 'qw-ci.local' -CertStoreLocation 'Cert:\LocalMachine\My' -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddDays(7)
  Import-Module WebAdministration
  if (-not (Get-WebBinding -Name 'Default Web Site' -Protocol https -ErrorAction SilentlyContinue)) {
    New-WebBinding -Name 'Default Web Site' -Protocol https -Port 443 -IPAddress '*'
  }
  (Get-WebBinding -Name 'Default Web Site' -Protocol https).AddSslCertificate($cert.Thumbprint, 'My')
  Start-Sleep -Seconds 2
  $expect.iis = [bool](Get-NetTCPConnection -State Listen -LocalPort 443 -ErrorAction SilentlyContinue)
  Note "IIS HTTPS on 443: $($expect.iis)"
} catch { Warn "IIS setup failed: $($_.Exception.Message)" }

# AD CS standalone root CA (RSA-2048 / SHA-256 - classical, should be flagged).
try {
  Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools | Out-Null
  Install-AdcsCertificationAuthority -CAType StandaloneRootCA -CACommonName 'QW-CI-Root' `
    -CryptoProviderName 'RSA#Microsoft Software Key Storage Provider' -KeyLength 2048 `
    -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 1 -Force | Out-Null
  $expect.adcs = [bool](Get-Service CertSvc -ErrorAction SilentlyContinue)
  Note "AD CS root CA: $($expect.adcs)"
} catch { Warn "AD CS setup failed: $($_.Exception.Message)" }

# DNS Server with a DNSSEC-signed, file-backed zone.
try {
  Install-WindowsFeature DNS -IncludeManagementTools | Out-Null
  Add-DnsServerPrimaryZone -Name 'qw-ci.test' -ZoneFile 'qw-ci.test.dns'
  Invoke-DnsServerZoneSign -ZoneName 'qw-ci.test' -SignWithDefault -Force
  $expect.dnssec = [bool]((Get-DnsServerZone -Name 'qw-ci.test').IsSigned)
  Note "DNSSEC-signed zone: $($expect.dnssec)"
} catch { Warn "DNS / DNSSEC setup failed: $($_.Exception.Message)" }

# A running Windows container (Docker Engine ships on some runner images).
try {
  if (Get-Command docker -ErrorAction SilentlyContinue) {
    $build = [Environment]::OSVersion.Version.Build
    $tag = if ($build -ge 26100) { 'ltsc2025' } else { 'ltsc2022' }
    docker run -d --name qw-ci-nano "mcr.microsoft.com/windows/nanoserver:$tag" ping -t localhost | Out-Null
    $expect.docker = ($LASTEXITCODE -eq 0)
    Note "Windows container (nanoserver:$tag): $($expect.docker)"
  } else { Note 'Docker not on this runner image; container checks skipped' }
} catch { Warn "Container setup failed: $($_.Exception.Message)" }

$out = if ($env:QW_EXPECT) { $env:QW_EXPECT } else { Join-Path $env:RUNNER_TEMP 'qw-expect.json' }
$expect | ConvertTo-Json | Set-Content -Path $out -Encoding ascii
Get-Content $out
