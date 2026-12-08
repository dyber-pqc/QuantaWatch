# CI only: install SQL Server Express on a Windows runner and configure it the
# way an administrator hardens a real instance - TCP on a fixed port, Force
# Encryption with a certificate from the machine store - so the agent's TDS /
# TLS fingerprint can be checked against SQL Server running natively on
# Windows (the Linux job covers the SQL Server containers).
#
#   powershell -File setup-sqlserver-windows.ps1 -Version 2022|2025 [-Port 14333] [-ExpectOut expect.json]
#
# Steps: install (unattended), stop the service, enable TCP on -Port (no
# dynamic ports), create a self-signed RSA 2048 server-auth certificate in
# LocalMachine\My, grant the SQL Server service account read access to its
# private key, set the certificate thumbprint and ForceEncryption=1 for the
# instance, start the service and wait until it listens on the port. Writes the expected fingerprint for
# probe-listener.ps1 / validate-report.ps1 to -ExpectOut.
param(
  [ValidateSet('2022', '2025')] [string]$Version = '2022',
  [int]$Port = 14333,
  [string]$Instance = 'SQLEXPRESS',
  [string]$ExpectOut = "$env:RUNNER_TEMP\qw-expect-sqlserver.json",
  [int]$InstallTimeoutMinutes = 30,
  [int]$StartTimeoutSeconds = 240
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$svc = if ($Instance -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$Instance" }
$work = Join-Path $env:RUNNER_TEMP 'mssql-setup'
New-Item -ItemType Directory -Force $work | Out-Null

function Invoke-Download([string]$url, [string]$out) {
  for ($i = 1; $i -le 4; $i++) {
    try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $out -TimeoutSec 600; return } catch {
      Write-Host "download attempt $i failed: $($_.Exception.Message)"; Start-Sleep -Seconds (10 * $i)
    }
  }
  throw "could not download $url"
}
function Invoke-Timed([string]$exe, [string[]]$argv, [int]$minutes) {
  Write-Host "> $exe $($argv -join ' ')"
  $p = Start-Process -FilePath $exe -ArgumentList $argv -PassThru -NoNewWindow
  # Read the handle now: without it, Windows PowerShell's Process object
  # reports an empty ExitCode once the process has exited.
  $null = $p.Handle
  if (-not $p.WaitForExit($minutes * 60 * 1000)) { try { $p.Kill() } catch { }; throw "$exe timed out after $minutes minutes" }
  $p.WaitForExit()
  return $p.ExitCode
}
function Show-SetupLogs {
  $logs = Join-Path $env:ProgramFiles 'Microsoft SQL Server'
  Get-ChildItem $logs -Recurse -Filter 'Summary*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | ForEach-Object {
    Write-Host "---- $($_.FullName)"; Get-Content $_.FullName -Tail 60
  }
}

# ------------------------------------------------------------------ install --
if (-not (Get-Service -Name $svc -ErrorAction SilentlyContinue)) {
  Write-Host "Installing SQL Server $Version Express ($Instance)"
  if ($Version -eq '2022') {
    # Self-extracting media; extract, then run setup unattended.
    $exe = Join-Path $work 'SQLEXPR_x64_ENU.exe'
    Invoke-Download 'https://download.microsoft.com/download/3/8/d/38de7036-2433-4207-8eae-06e247e17b25/SQLEXPR_x64_ENU.exe' $exe
    $rc = Invoke-Timed $exe @('/qs', "/x:$work\setup") 10
    if ($rc -ne 0) { throw "media extraction exited $rc" }
    $rc = Invoke-Timed "$work\setup\setup.exe" @('/Q', '/ACTION=Install', "/INSTANCENAME=$Instance", '/FEATURES=SQLEngine',
      '/UPDATEENABLED=0', '/SQLSYSADMINACCOUNTS=BUILTIN\Administrators', '/TCPENABLED=1', '/NPENABLED=0',
      '/IACCEPTSQLSERVERLICENSETERMS', '/SUPPRESSPRIVACYSTATEMENTNOTICE') $InstallTimeoutMinutes
  } else {
    # SQL Server 2025 Express ships as a bootstrapper that downloads the media.
    $exe = Join-Path $work 'SQL2025-SSEI-Expr.exe'
    Invoke-Download 'https://download.microsoft.com/download/7ab8f535-7eb8-4b16-82eb-eca0fa2d38f3/SQL2025-SSEI-Expr.exe' $exe
    $rc = Invoke-Timed $exe @('/IACCEPTSQLSERVERLICENSETERMS', '/ENU', '/ACTION=Install', '/QUIET') $InstallTimeoutMinutes
  }
  # 3010 = success, reboot required (not needed for the engine to run).
  if ($rc -ne 0 -and $rc -ne 3010) { Show-SetupLogs; throw "SQL Server setup exited $rc" }
}
$service = Get-Service -Name $svc -ErrorAction SilentlyContinue
if (-not $service) { Show-SetupLogs; throw "service $svc not found after setup" }

$instId = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL').$Instance
if (-not $instId) { throw "instance $Instance not registered" }
$root = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instId\MSSQLServer"
$net = "$root\SuperSocketNetLib"
$errorLog = ((Get-ItemProperty "$root\Parameters").PSObject.Properties | Where-Object { "$($_.Value)" -like '-e*' } | Select-Object -First 1).Value -replace '^-e', ''
Write-Host "instance $Instance = $instId, service $svc, ERRORLOG $errorLog"
Stop-Service -Name $svc -Force

# ---------------------------------------------------------------- network --
Set-ItemProperty "$net\Tcp" -Name Enabled -Value 1 -Type DWord
Set-ItemProperty "$net\Tcp\IPAll" -Name TcpDynamicPorts -Value ''
Set-ItemProperty "$net\Tcp\IPAll" -Name TcpPort -Value "$Port"

# ------------------------------------------------------------ certificate --
# SQL Server wants: LocalMachine\My, server-auth EKU, the machine's name as
# subject, a private key the service account can read.
$fqdn = try { [Net.Dns]::GetHostEntry('').HostName } catch { $env:COMPUTERNAME }
$cert = New-SelfSignedCertificate -DnsName @($fqdn, $env:COMPUTERNAME, 'localhost') -Subject "CN=$fqdn" `
  -CertStoreLocation 'Cert:\LocalMachine\My' -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
  -KeyExportPolicy NonExportable -KeyUsage DigitalSignature, KeyEncipherment `
  -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') -NotAfter (Get-Date).AddDays(30)
$thumb = $cert.Thumbprint
Write-Host "certificate CN=$fqdn thumbprint $thumb"

function Get-KeyFile($c) {
  # CNG key (Microsoft Software Key Storage Provider, the default) or a
  # legacy CSP key container.
  $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
  if ($rsa -is [Security.Cryptography.RSACng]) {
    return Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$($rsa.Key.UniqueName)"
  }
  if ($rsa -is [Security.Cryptography.RSACryptoServiceProvider]) {
    return Join-Path $env:ProgramData "Microsoft\Crypto\RSA\MachineKeys\$($rsa.CspKeyContainerInfo.UniqueKeyContainerName)"
  }
  throw "unexpected private key type $($rsa.GetType().FullName)"
}
function Grant-KeyRead([string]$account) {
  $file = Get-KeyFile (Get-Item "Cert:\LocalMachine\My\$thumb")
  if (-not (Test-Path $file)) { throw "private key file $file not found" }
  $acl = Get-Acl $file
  $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($account, 'Read', 'Allow')))
  Set-Acl -Path $file -AclObject $acl
  Write-Host "granted Read on $file to $account"
}
$account = (Get-CimInstance Win32_Service -Filter "Name='$svc'").StartName
Grant-KeyRead $account

Set-ItemProperty $net -Name Certificate -Value $thumb.ToLowerInvariant()
Set-ItemProperty $net -Name ForceEncryption -Value 1 -Type DWord

# ------------------------------------------------------------------ start --
function Test-Port([int]$p) {
  $c = New-Object Net.Sockets.TcpClient
  try { $ar = $c.BeginConnect('127.0.0.1', $p, $null, $null); return ($ar.AsyncWaitHandle.WaitOne(1000) -and $c.Connected) } catch { return $false } finally { $c.Close() }
}
function Get-ErrorLog { if ($errorLog -and (Test-Path $errorLog)) { return @(Get-Content $errorLog -ErrorAction SilentlyContinue) }; return @() }
function Start-AndWait {
  try { Start-Service -Name $svc -ErrorAction Stop } catch { Write-Host "Start-Service: $($_.Exception.Message)" }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt $StartTimeoutSeconds) {
    $state = (Get-Service -Name $svc).Status
    # With ForceEncryption=1 the engine refuses to start if it cannot load the
    # configured certificate; the probe then checks it is the one served.
    if ($state -eq 'Running' -and (Test-Port $Port)) { return $true }
    if ($state -eq 'Stopped' -and $sw.Elapsed.TotalSeconds -gt 20) { return $false }
    Start-Sleep -Seconds 3
  }
  return $false
}
function Show-ErrorLog {
  Write-Host "---- $errorLog (certificate / network lines and tail)"
  $log = Get-ErrorLog
  $log | Where-Object { $_ -match 'certificate|encryption|listening|TLS|SSL|error' } | Select-Object -Last 40 | ForEach-Object { Write-Host $_ }
  $log | Select-Object -Last 20 | ForEach-Object { Write-Host $_ }
}

if (-not (Start-AndWait)) {
  Show-ErrorLog
  # Keep the job useful if the per-key grant is not enough on this image, but
  # say so loudly: production instances should keep the virtual account.
  Write-Host "::warning::SQL Server did not start with the certificate as $account; retrying as LocalSystem"
  Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
  & sc.exe config $svc obj= LocalSystem | Out-Host
  if (-not (Start-AndWait)) { Show-ErrorLog; throw "SQL Server $svc did not start with Force Encryption on port $Port" }
}
Show-ErrorLog
$loaded = @(Get-ErrorLog | Where-Object { $_ -match [regex]::Escape($thumb) -and $_ -match 'loaded' }).Count -gt 0
if (-not $loaded) { Write-Host "::notice::ERRORLOG does not name certificate $thumb as loaded (message format may differ in SQL Server $Version); the TLS probe checks the served certificate" }
Write-Host "SQL Server $Version ($svc) listening on $Port with Force Encryption, certificate $thumb"

# What the fingerprint must show: ENCRYPT_REQ, TLS 1.2 (TDS 7.x encryption;
# TLS 1.3 needs TDS 8.0 strict), an AEAD suite, and this RSA 2048 certificate.
$expect = [ordered]@{
  sqlserver = @([ordered]@{
      port             = $Port
      encryption       = 'required'
      tlsVersion       = '^TLS 1\.[23]$'
      cipher           = 'GCM|CHACHA20'
      certKeyAlgorithm = '^RSA'
      certKeyBits      = 2048
      certSubject      = [regex]::Escape("CN=$fqdn")
    })
}
[IO.File]::WriteAllText($ExpectOut, ($expect | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
Get-Content $ExpectOut
