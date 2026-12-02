#!/bin/sh
# QuantaWatch host agent (Linux / macOS / Unix) - read-only crypto inventory.
# Requires only POSIX sh + curl; uses openssl, ss/lsof, docker/podman, jq when
# present.
#
# PASSIVE mode (default) sends nothing but the final report. It reads: TPM or
# Apple Secure Enclave, Secure Boot, measured boot, disk encryption (LUKS /
# FileVault), the OS crypto provider's PQC support, sshd key exchange, SSH host
# keys, listening sockets and established crypto peers, container engines
# (Docker, Podman, containerd) and image metadata, and language runtimes /
# bundled OpenSSL builds.
#
# ACTIVE mode additionally handshake-probes THIS host's own listening services
# over loopback with `openssl s_client` (incl. STARTTLS for SMTP / IMAP / POP3 /
# FTP / LDAP / PostgreSQL / MySQL, and SQL Server's TLS-inside-TDS via a small
# Perl relay when perl is present) and runs read-only version commands inside
# running containers. It never probes other hosts and never logs in.
#
#   QW_URL=https://gateway:9091 QW_TOKEN=<enrollment-token> sh qw-agent.sh
#
# Settings (environment): QW_URL, QW_TOKEN, QW_MODE=passive|active,
# QW_DRYRUN=1 (print only), QW_OUT=<file>, QW_MAX_PROBES=<n> (default 64),
# QW_CONTAINER_EXEC=0, QW_SKIP_BUNDLED=1, QW_INSECURE=1 (labs only).
set -u
QW_URL="${QW_URL:-}"; QW_TOKEN="${QW_TOKEN:-}"
QW_MODE="${QW_MODE:-passive}"; [ "$QW_MODE" = active ] || QW_MODE=passive
QW_DRYRUN="${QW_DRYRUN:-0}"; QW_OUT="${QW_OUT:-}"
QW_MAX_PROBES="${QW_MAX_PROBES:-64}"; QW_CONTAINER_EXEC="${QW_CONTAINER_EXEC:-1}"
QW_SKIP_BUNDLED="${QW_SKIP_BUNDLED:-0}"; QW_INSECURE="${QW_INSECURE:-0}"
AGENT_VERSION="qw-agent/2.0"
if [ "$QW_DRYRUN" != 1 ] && { [ -z "$QW_URL" ] || [ -z "$QW_TOKEN" ]; }; then
  echo "usage: QW_URL=https://gateway:9091 QW_TOKEN=<token> sh qw-agent.sh   (or QW_DRYRUN=1)" >&2
  exit 2
fi

# ---------------------------------------------------------------- helpers --
have() { command -v "$1" >/dev/null 2>&1; }
# JSON string escaping (drops control characters).
js() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\000-\037'; }
jstr() { if [ -n "$1" ]; then printf '"%s"' "$(js "$1")"; else printf 'null'; fi; }
jnum() { case "$1" in ''|*[!0-9]*) printf 'null' ;; *) printf '%s' "$1" ;; esac; }
# Append a JSON element to the list held in the variable named $1.
jadd() { eval "_cur=\${$1}"; if [ -n "$_cur" ]; then eval "$1=\"\${$1},\$2\""; else eval "$1=\"\$2\""; fi; }
# Run with a timeout (coreutils timeout, or perl alarm on macOS).
run_to() {
  _t="$1"; shift
  if have timeout; then timeout "$_t" "$@"
  elif have perl; then perl -e 'alarm shift; exec @ARGV' "$_t" "$@"
  else "$@"; fi
}
WARN=""
warn() { jadd WARN "$(jstr "$1")"; }

OSNAME=$(uname -s 2>/dev/null || echo unknown)
ARCH=$(uname -m 2>/dev/null || echo unknown)
HOST=$(hostname 2>/dev/null || uname -n)
IS_ROOT=false; [ "$(id -u 2>/dev/null)" = 0 ] && IS_ROOT=true
[ "$IS_ROOT" = true ] || warn "not root: process names, sshd -T and some firmware facts may be missing"

case "$OSNAME" in
  Darwin)
    OSKIND=macos
    MACVER=$(sw_vers -productVersion 2>/dev/null)
    OSV="macOS $MACVER ($(sw_vers -buildVersion 2>/dev/null))"
    ;;
  Linux)
    OSKIND=linux
    OSV=$( ( . /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-}" ) 2>/dev/null )
    [ -n "$OSV" ] || OSV=$(uname -sr)
    ;;
  *) OSKIND=other; OSV=$(uname -sr) ;;
esac

VIRT=false
if have systemd-detect-virt; then systemd-detect-virt -q 2>/dev/null && VIRT=true
elif [ "$OSKIND" = macos ] && sysctl -n kern.hv_vmm_present 2>/dev/null | grep -q 1; then VIRT=true; fi

# ------------------------------------------------- root of trust / firmware --
TPM_JSON='{"present":false}'; SB_JSON=''; MB_JSON=''; DE_JSON='{"enabled":false}'
if [ "$OSKIND" = macos ]; then
  # Apple silicon and T2 Macs: the Secure Enclave (P-256 only) is the root of
  # trust; the boot chain is verified by Apple's Image4 signatures.
  SEP=false
  if [ "$ARCH" = arm64 ]; then SEP=true
  elif system_profiler SPiBridgeDataType 2>/dev/null | grep -qi 'T2'; then SEP=true; fi
  if [ "$SEP" = true ]; then
    TPM_JSON='{"present":true,"version":"Secure Enclave","manufacturer":"Apple","algorithms":["ecc-p256"],"kind":"secure-enclave"}'
    SB_JSON='{"enabled":true,"signatureAlgorithm":"Apple Image4 (classical ECDSA/RSA)"}'
  fi
  if fdesetup status 2>/dev/null | grep -qi 'FileVault is On'; then
    DE_JSON='{"enabled":true,"kind":"FileVault","cipher":"AES-XTS","keyBits":256}'
  fi
else
  TPM_PRESENT=false; TPM_VER="2.0"; TPM_ALGS=""
  if [ -e /dev/tpm0 ] || [ -e /dev/tpmrm0 ] || [ -d /sys/class/tpm/tpm0 ]; then
    TPM_PRESENT=true
    [ -r /sys/class/tpm/tpm0/tpm_version_major ] && TPM_VER="$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null).0"
    if have tpm2_getcap; then
      TPM_ALGS=$(tpm2_getcap algorithms 2>/dev/null | grep -oiE '^ *(rsa|ecc|sha1|sha256|sha384|aes)' | tr -d ' ' | tr 'A-Z' 'a-z' | sort -u | tr '\n' ' ')
    fi
  fi
  [ -z "$TPM_ALGS" ] && [ "$TPM_PRESENT" = true ] && TPM_ALGS="rsa2048 ecc-p256 sha256"
  A=""; for a in $TPM_ALGS; do jadd A "$(jstr "$a")"; done
  TPM_JSON="{\"present\":$TPM_PRESENT,\"version\":$(jstr "$TPM_VER"),\"algorithms\":[$A],\"kind\":\"tpm\"}"

  SB_ENABLED=false
  if have mokutil; then
    mokutil --sb-state 2>/dev/null | grep -qi enabled && SB_ENABLED=true
  elif [ -d /sys/firmware/efi ]; then
    f=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -1)
    if [ -n "$f" ]; then
      last=$(od -An -tu1 "$f" 2>/dev/null | tr -s ' ' '\n' | grep -v '^$' | tail -1)
      [ "$last" = "1" ] && SB_ENABLED=true
    fi
  fi
  [ -d /sys/firmware/efi ] && SB_JSON="{\"enabled\":$SB_ENABLED}"

  if [ "$TPM_PRESENT" = true ]; then
    MB_PRESENT=false; MB_BANK="SHA-256"
    [ -e /sys/kernel/security/tpm0/binary_bios_measurements ] && MB_PRESENT=true
    if have tpm2_pcrread; then
      banks=$(tpm2_pcrread 2>/dev/null | grep -oE '^ *sha(1|256|384|512)' | tr -d ' ' | sort -u | tr '\n' ' ')
      case "$banks" in *sha256*) MB_BANK="SHA-256" ;; *sha1*) MB_BANK="SHA-1" ;; esac
    fi
    MB_JSON="{\"present\":$MB_PRESENT,\"pcrBank\":\"$MB_BANK\"}"
  fi

  DE_ENABLED=false; DE_KIND=""; DE_CIPHER=""; DE_BITS=""
  if have lsblk && lsblk -o TYPE 2>/dev/null | grep -qi crypt; then DE_ENABLED=true; DE_KIND="LUKS"; fi
  if [ "$DE_ENABLED" = true ] && have cryptsetup; then
    m=$(ls /dev/mapper 2>/dev/null | grep -vi control | head -1)
    if [ -n "$m" ]; then
      DE_CIPHER=$(cryptsetup status "$m" 2>/dev/null | awk '/cipher:/{print $2}')
      DE_BITS=$(cryptsetup status "$m" 2>/dev/null | awk '/keysize:/{print $2}')
    fi
  fi
  # XTS splits the key in two: a 512-bit XTS key is AES-256.
  case "$DE_CIPHER" in *xts*) [ "${DE_BITS:-0}" -ge 512 ] 2>/dev/null && DE_BITS=256 || { [ -n "$DE_BITS" ] && DE_BITS=$((DE_BITS / 2)); } ;; esac
  [ "$DE_ENABLED" = true ] && [ -z "$DE_CIPHER" ] && { DE_CIPHER="aes-xts-plain64"; DE_BITS=256; }
  [ "$DE_ENABLED" = true ] && DE_JSON="{\"enabled\":true,\"kind\":$(jstr "$DE_KIND"),\"cipher\":$(jstr "$DE_CIPHER"),\"keyBits\":$(jnum "$DE_BITS")}"
fi

# --------------------------------------------------- OS crypto / TLS stack --
OPENSSL_BIN=""; have openssl && OPENSSL_BIN=$(command -v openssl)
OSSL_VER=""; [ -n "$OPENSSL_BIN" ] && OSSL_VER=$(openssl version 2>/dev/null | head -1)
OSC_JSON=""; TLS_JSON=""
if [ "$OSKIND" = macos ]; then
  # CryptoKit gained ML-KEM / ML-DSA, and URLSession / Network.framework offer
  # X25519MLKEM768 by default, in macOS 26.
  MAJ=${MACVER%%.*}
  if [ "${MAJ:-0}" -ge 26 ] 2>/dev/null; then
    OSC_JSON="{\"provider\":\"Apple CryptoKit\",\"mlKem\":true,\"mlDsa\":true,\"detail\":\"macOS $MACVER: CryptoKit ML-KEM/ML-DSA; Network.framework offers X25519MLKEM768.\"}"
    TLS_JSON='{"stack":"Network.framework","groups":["X25519MLKEM768","X25519","secp256r1"],"source":"os-version"}'
  else
    OSC_JSON="{\"provider\":\"Apple CryptoKit\",\"mlKem\":false,\"mlDsa\":false,\"detail\":\"macOS $MACVER predates CryptoKit PQC (macOS 26).\"}"
  fi
elif [ -n "$OPENSSL_BIN" ]; then
  KEM=false; DSA=false
  openssl list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM' && KEM=true
  openssl list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA' && DSA=true
  OSC_JSON="{\"provider\":$(jstr "${OSSL_VER%% [0-9][0-9] *}"),\"mlKem\":$KEM,\"mlDsa\":$DSA}"
  G=""
  for g in $(openssl list -tls-groups 2>/dev/null | tr ':' ' '); do jadd G "$(jstr "$g")"; done
  POL=""; have update-crypto-policies && POL=$(update-crypto-policies --show 2>/dev/null)
  if [ -n "$G" ]; then TLS_JSON="{\"stack\":\"OpenSSL\",\"groups\":[$G],\"policy\":$(jstr "$POL")}"; fi
fi

# -------------------------------------------------------- sshd + host keys --
SSHD_JSON=""
if have sshd || [ -x /usr/sbin/sshd ]; then
  SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
  KEX=$("$SSHD" -T 2>/dev/null | awk '/^kexalgorithms /{print $2}')
  [ -z "$KEX" ] && KEX=$(grep -iE '^[[:space:]]*KexAlgorithms[[:space:]]' /etc/ssh/sshd_config 2>/dev/null | head -1 | awk '{print $2}')
  if [ -n "$KEX" ]; then
    K=""; for k in $(printf '%s' "$KEX" | tr ',' ' '); do jadd K "$(jstr "$k")"; done
    SSHV=$(ssh -V 2>&1 | head -1)
    SSHD_JSON="\"sshd\":{\"kexAlgorithms\":[$K],\"version\":$(jstr "$SSHV")}"
  fi
fi
SSH_JSON=""
for k in /etc/ssh/ssh_host_*_key.pub; do
  [ -e "$k" ] || continue
  info=$(ssh-keygen -lf "$k" 2>/dev/null) || continue
  bits=$(printf '%s' "$info" | awk '{print $1}')
  typ=$(printf '%s' "$info" | awk '{print $NF}' | tr -d '()')
  [ -z "$typ" ] && continue
  case "$typ" in RSA) typ="ssh-rsa";; ED25519) typ="ssh-ed25519";; ECDSA) typ="ecdsa-sha2";; esac
  jadd SSH_JSON "{\"type\":$(jstr "$typ"),\"bits\":$(jnum "$bits")}"
done

# --------------------------------------------------------------- listeners --
# One line per port: "port addr process"
LISTEN_RAW=""
if have ss; then
  LISTEN_RAW=$(ss -Hltnp 2>/dev/null | awk '{
      la=$4; n=split(la,p,":"); port=p[n]; addr=substr(la,1,length(la)-length(port)-1);
      proc=""; if (match($0,/users:\(\("[^"]+"/)) { proc=substr($0,RSTART+9,RLENGTH-10) }
      print port, addr, proc }')
elif have lsof; then
  LISTEN_RAW=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{
      la=$9; n=split(la,p,":"); port=p[n]; addr=substr(la,1,length(la)-length(port)-1);
      print port, addr, $1 }')
elif have netstat; then
  LISTEN_RAW=$(netstat -ltn 2>/dev/null | awk '/LISTEN/{la=$4; n=split(la,p,":"); port=p[n]; print port, substr(la,1,length(la)-length(port)-1), "" }')
elif [ -r /proc/net/tcp ]; then
  # Minimal hosts / images without ss, netstat or lsof: read the kernel table
  # directly (state 0A = LISTEN; addresses are little-endian hex).
  LISTEN_RAW=$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '
    function hex(s,  i,c,v) { v=0; s=toupper(s); for (i=1;i<=length(s);i++) { c=index("0123456789ABCDEF",substr(s,i,1))-1; v=v*16+c }; return v }
    $4=="0A" { split($2,a,":"); port=hex(a[2]); h=a[1]
      if (length(h)==8) addr=hex(substr(h,7,2)) "." hex(substr(h,5,2)) "." hex(substr(h,3,2)) "." hex(substr(h,1,2))
      else if (h=="00000000000000000000000000000000") addr="::"
      else if (h=="00000000000000000000000001000000") addr="::1"
      else addr="v6"
      print port, addr, "" }')
fi
LISTEN_RAW=$(printf '%s\n' "$LISTEN_RAW" | grep -E '^[0-9]+ ' | sort -n -k1,1 -k2,2 | awk '
  { exposed = ($2 !~ /^(127\.|\[::1\]|::1|localhost)/) ? 1 : 0
    if ($1 in seen) { if (exposed) ex[$1]=1; next }
    seen[$1]=1; ex[$1]=exposed; addr[$1]=$2; proc[$1]=$3; order[++n]=$1 }
  END { for (i=1;i<=n;i++) { p=order[i]; print p, addr[p], ex[p], proc[p] } }')

# Established connections to crypto ports (passive peer discovery).
PEERS_JSON=""
CRYPTO_PORTS=" 22 443 465 636 853 989 990 993 995 1433 2376 3269 3389 5061 5432 5986 6443 8443 9443 "
PEERS_RAW=""
if have ss; then PEERS_RAW=$(ss -Htn state established 2>/dev/null | awk '{print $4}')
elif have netstat; then PEERS_RAW=$(netstat -an -p tcp 2>/dev/null | awk '/ESTABLISHED/{print $5}' | sed 's/\.\([0-9]*\)$/:\1/'); fi
PEERS_RAW=$(printf '%s\n' "$PEERS_RAW" | grep -vE '^(127\.|\[::1\]|::1)' | while read -r peer; do
  [ -n "$peer" ] || continue
  pp=${peer##*:}
  # Leading "(" on the pattern: bash 3.2 (macOS /bin/sh) mis-parses a bare
  # `pat)` inside $( ... ) as the end of the command substitution.
  case "$CRYPTO_PORTS" in (*" $pp "*) printf '%s\n' "$peer" ;; esac
done | sort | uniq -c | sort -rn | head -50)
printf '%s\n' "$PEERS_RAW" | while read -r cnt peer; do
  [ -n "${peer:-}" ] && printf '{"remote":%s,"count":%s}\n' "$(jstr "$peer")" "$(jnum "$cnt")"
done > "${TMPDIR:-/tmp}/qw-peers.$$"
while read -r line; do jadd PEERS_JSON "$line"; done < "${TMPDIR:-/tmp}/qw-peers.$$"
rm -f "${TMPDIR:-/tmp}/qw-peers.$$"

# ---------------------------------------------------------- active probing --
OSSL_PQC=false
[ -n "$OPENSSL_BIN" ] && openssl list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM' && OSSL_PQC=true
# Where to connect for a listener: its own bind address, loopback for wildcards.
probe_host() {
  case "$1" in
    0.0.0.0|\*|'') echo 127.0.0.1 ;;
    ::|\[::\]|v6|::1|\[::1\]) echo '[::1]' ;;
    \[*) echo "$1" ;;
    *:*) echo "[$1]" ;;
    *) echo "$1" ;;
  esac
}
probe_tls() {
  # $1 host, $2 port, $3 starttls protocol (or empty). Prints a JSON probe object.
  _host="$1"; _port="$2"; _st="$3"; _args=""
  [ -n "$_st" ] && _args="-starttls $_st"
  [ "$OSSL_PQC" = true ] && _args="$_args -groups X25519MLKEM768:X25519:P-256:P-384"
  # shellcheck disable=SC2086
  _out=$(run_to 6 openssl s_client -connect "$_host:$_port" -servername localhost $_args </dev/null 2>&1)
  tls_json "$_out"
}
tls_json() {
  # `openssl s_client` output ($1) -> JSON probe object.
  _out="$1"
  _ver=$(printf '%s\n' "$_out" | awk -F': *' '/^ *Protocol *:/{print $2; exit}')
  [ -z "$_ver" ] && _ver=$(printf '%s\n' "$_out" | sed -n 's/^New, \(TLSv[0-9.]*\), Cipher is .*/\1/p' | head -1)
  _cip=$(printf '%s\n' "$_out" | sed -n 's/^New, TLSv[0-9.]*, Cipher is \(.*\)/\1/p' | head -1)
  [ -z "$_cip" ] && _cip=$(printf '%s\n' "$_out" | awk -F': *' '/^ *Cipher *:/{print $2; exit}')
  _kx=$(printf '%s\n' "$_out" | sed -n 's/^Negotiated TLS1.3 group: \(.*\)/\1/p' | head -1)
  # "Server Temp Key" (OpenSSL 1.1 / LibreSSL) or "Peer Temp Key" (OpenSSL 3.x).
  [ -z "$_kx" ] && _kx=$(printf '%s\n' "$_out" | awk -F': *' '/^(Server|Peer) Temp Key:/{split($2,a,","); print a[1]; exit}')
  # A peer that hangs up mid-handshake still gets "Protocol : TLSv1.3" from
  # OpenSSL 3.x, but "New, (NONE), Cipher is (NONE)".
  case "$_out" in *"Cipher is (NONE)"*) _cip="(NONE)" ;; esac
  if [ -z "$_ver" ] || [ -z "$_cip" ] || [ "$_cip" = "0000" ] || [ "$_cip" = "(NONE)" ]; then
    printf '{"kind":"tls","ok":false,"error":"no TLS handshake"}'; return
  fi
  case "$_ver" in TLSv1.3) _vn="TLS 1.3";; TLSv1.2) _vn="TLS 1.2";; TLSv1.1) _vn="TLS 1.1";; TLSv1) _vn="TLS 1.0";; *) _vn="$_ver";; esac
  _cert=$(printf '%s\n' "$_out" | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' | openssl x509 -noout -text -subject 2>/dev/null)
  _sig=$(printf '%s\n' "$_cert" | awk -F': *' '/Signature Algorithm:/{print $2; exit}')
  _ka=$(printf '%s\n' "$_cert" | awk -F': *' '/Public Key Algorithm:/{print $2; exit}')
  _kb=$(printf '%s\n' "$_cert" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -1)
  _na=$(printf '%s\n' "$_cert" | awk -F' : ' '/Not After/{print $2; exit}')
  _sub=$(printf '%s\n' "$_cert" | sed -n 's/^subject=\s*//p' | head -1)
  case "$_ka" in rsaEncryption) _ka=RSA;; id-ecPublicKey) _ka=ECC;; esac
  printf '{"kind":"tls","ok":true,"tlsVersion":%s,"cipher":%s,"keyExchange":%s,"certSubject":%s,"certSignatureAlgorithm":%s,"certKeyAlgorithm":%s,"certKeyBits":%s,"certNotAfterText":%s}' \
    "$(jstr "$_vn")" "$(jstr "$_cip")" "$(jstr "$_kx")" "$(jstr "$_sub")" "$(jstr "$_sig")" "$(jstr "$_ka")" "$(jnum "$_kb")" "$(jstr "$_na")"
}
probe_ssh() {
  _b=""
  have nc && _b=$(run_to 3 nc "$(printf '%s' "$1" | tr -d '[]')" "$2" </dev/null 2>/dev/null | head -1 | tr -d '\r')
  case "$_b" in SSH-*) printf '{"kind":"ssh","ok":true,"banner":%s}' "$(jstr "$_b")" ;; *) printf '{"kind":"ssh","ok":false}' ;; esac
}
# SQL Server (TDS 7.x) negotiates encryption in a plaintext PRELOGIN message
# and then runs the TLS handshake *inside* PRELOGIN packets, which neither sh
# nor `openssl s_client` can frame. This Perl (core modules only) sends the
# PRELOGIN, prints "TDS <encryption> <version>", and in relay mode runs the
# given s_client against a one-shot loopback relay that wraps its handshake in
# TDS packets. It never logs in. No single quotes in here (sh quoting).
TDS_PL='
use strict; use IO::Socket::INET; use IO::Select;
my ($h, $p, $mode, @cmd) = @ARGV; $h =~ s/^\[//; $h =~ s/\]$//;
my $cls = eval { require IO::Socket::IP; 1 } ? q{IO::Socket::IP} : q{IO::Socket::INET};
$SIG{ALRM} = sub { exit 3 }; alarm 15;
my $s = $cls->new(PeerAddr => $h, PeerPort => $p, Proto => q{tcp}, Timeout => 3) or exit 1;
binmode $s;
my @o = ([0, qq{\x10\0\0\0\0\0}], [1, qq{\0}], [2, qq{\0}], [3, qq{\0\0\0\0}], [4, qq{\0}]);
my ($hd, $dt) = (q{}, q{}); my $off = 5 * @o + 1;
for (@o) { $hd .= pack(q{Cnn}, $_->[0], $off + length($dt), length($_->[1])); $dt .= $_->[1] }
my $body = $hd . qq{\xff} . $dt;
syswrite($s, pack(q{CCnnCC}, 0x12, 1, 8 + length($body), 0, 1, 0) . $body);
sub rd { my ($n) = @_; my $b = q{};
  while (length($b) < $n) { IO::Select->new($s)->can_read(3) or return; sysread($s, $b, $n - length($b), length($b)) or return }
  return $b }
my $resp = q{};
while (1) {
  my $th = rd(8); defined $th or exit 2;
  my ($t, $st, $l) = unpack(q{CCn}, $th); ($t == 4 || $t == 0x12) && $l >= 8 or exit 2;
  my $pl = $l > 8 ? rd($l - 8) : q{}; defined $pl or exit 2;
  $resp .= $pl; last if $st & 1 or length($resp) > 65536;
}
my ($enc, $ver) = (-1, q{-});
for (my $i = 0; $i + 5 <= length($resp) && ord(substr($resp, $i, 1)) != 0xff; $i += 5) {
  my ($t, $o, $l) = unpack(q{Cnn}, substr($resp, $i, 5));
  next if $o + $l > length($resp);
  $enc = ord(substr($resp, $o, 1)) & 15 if $t == 1 && $l >= 1;
  $ver = sprintf(q{%d.%d.%d}, unpack(q{CCn}, substr($resp, $o, 4))) if $t == 0 && $l >= 4;
}
$enc >= 0 or exit 2;
$| = 1; print qq{TDS $enc $ver\n};
exit 0 unless $mode eq q{relay} && $enc != 2;
my $ls = IO::Socket::INET->new(LocalAddr => q{127.0.0.1}, LocalPort => 0, Listen => 1, ReuseAddr => 1) or exit 4;
my $pid = fork; defined $pid or exit 4;
if (!$pid) { open(STDIN, q{<}, q{/dev/null}); open(STDERR, q{>&}, \*STDOUT); exec(@cmd, q{-connect}, q{127.0.0.1:} . $ls->sockport); exit 127 }
my $c; $c = $ls->accept if IO::Select->new($ls)->can_read(5);
if ($c) {
  binmode $c; my $id = 1; my $sb = q{}; my $io = IO::Select->new($c, $s);
  RELAY: while (my @r = $io->can_read(6)) {
    for my $fh (@r) {
      my $buf; my $n = sysread($fh, $buf, 4088); last RELAY unless $n;
      if ($fh == $c) { syswrite($s, pack(q{CCnnCC}, 0x12, 1, 8 + $n, 0, $id++ & 255, 0) . $buf); next }
      $sb .= $buf;
      while (length($sb) >= 8) {
        my $pl = unpack(q{n}, substr($sb, 2, 2)); last if $pl < 8 || length($sb) < $pl;
        syswrite($c, substr($sb, 8, $pl - 8)); substr($sb, 0, $pl) = q{};
      }
    }
  }
  close $c;
}
close $s; waitpid($pid, 0);
'
HAVE_PERL=false; have perl && HAVE_PERL=true
probe_tds() {
  # $1 host, $2 port. Prints a JSON probe object, or nothing when the port
  # does not answer a TDS PRELOGIN and is not TDS 8.0 strict either.
  _th="$1"; _tp="$2"; _tg=""
  [ "$OSSL_PQC" = true ] && _tg="-groups X25519MLKEM768:X25519:P-256:P-384"
  # TDS 8.0 strict: TLS first, ALPN tds/8.0 - plain s_client does it.
  # shellcheck disable=SC2086
  _sj=$(tls_json "$(run_to 6 openssl s_client -connect "$_th:$_tp" -servername localhost -alpn tds/8.0 $_tg </dev/null 2>&1)")
  _strict=false; case "$_sj" in *'"ok":true'*) _strict=true ;; esac
  _enc=""; _sv=""; _tj=""
  if [ "$HAVE_PERL" = true ]; then
    # shellcheck disable=SC2086
    _po=$(perl -e "$TDS_PL" "$_th" "$_tp" relay openssl s_client -servername localhost $_tg 2>/dev/null)
    _hd=$(printf '%s\n' "$_po" | sed -n 's/^TDS \([0-9]*\) \(.*\)$/\1 \2/p' | head -1)
    if [ -n "$_hd" ]; then
      case "${_hd%% *}" in 0) _enc=off ;; 1) _enc=on ;; 2) _enc=not_supported ;; 3) _enc=required ;; *) _enc="${_hd%% *}" ;; esac
      _sv="${_hd#* }"; [ "$_sv" = "-" ] && _sv=""
      [ "$_enc" != not_supported ] && _tj=$(tls_json "$_po")
    fi
  fi
  [ -z "$_enc" ] && [ "$_strict" = true ] && _enc=strict
  _extra="\"startTls\":\"tds\",\"service\":\"sqlserver\",\"tdsEncryption\":$(jstr "$_enc"),\"serverVersion\":$(jstr "$_sv"),\"tdsStrict\":$_strict"
  if [ -n "$_tj" ]; then :                      # TLS inside TDS 7.x PRELOGIN
  elif [ "$_strict" = true ]; then _tj="$_sj"   # strict-only, or TDS 7.x relay failed
  elif [ "$_enc" = not_supported ]; then _tj='{"kind":"tls","ok":true}'
  elif [ -n "$_enc" ]; then _tj='{"kind":"tls","ok":false,"error":"TDS TLS handshake failed"}'
  elif [ "$HAVE_PERL" = true ]; then return
  else
    printf '{"kind":"tls","ok":false,%s,"error":"sqlserver, TLS not fingerprinted (TDS framing needs perl)"}' "$_extra"; return
  fi
  [ "$_strict" = true ] && _extra="$_extra,\"strict\":$(printf '%s' "$_sj" | sed -e 's/,"certSubject".*$/}/' -e 's/^{"kind":"tls","ok":true,/{/')"
  printf '%s,%s}' "${_tj%\}}" "$_extra"
}
# Ports that do not start with TLS and are not STARTTLS-capable.
SKIP_PORTS=" 53 111 135 139 445 2049 6379 11211 "

LISTEN_JSON=""; NPROBED=0
TMPL="${TMPDIR:-/tmp}/qw-listen.$$"
printf '%s\n' "$LISTEN_RAW" > "$TMPL"
while read -r port addr exposed proc; do
  [ -n "${port:-}" ] || continue
  ex=false; [ "$exposed" = 1 ] && ex=true
  PJ=""
  if [ "$QW_MODE" = active ] && [ -n "$OPENSSL_BIN" ] && [ "$NPROBED" -lt "$QW_MAX_PROBES" ]; then
    case "$SKIP_PORTS" in *" $port "*) ;; *)
      NPROBED=$((NPROBED + 1))
      H=$(probe_host "$addr"); ST=""
      case "$port" in
        21) ST=ftp ;; 25|587) ST=smtp ;; 110) ST=pop3 ;; 143) ST=imap ;;
        389) ST=ldap ;; 3306) ST=mysql ;; 5432) ST=postgres ;;
      esac
      case "$port:$proc" in
        22:*|2222:*|*:sshd*) PJ=$(probe_ssh "$H" "$port") ;;
        # SQL Server: default instance, or any port sqlservr listens on.
        1433:*|*:sqlservr*) PJ=$(probe_tds "$H" "$port")
           [ -z "$PJ" ] && [ "$H" = '[::1]' ] && PJ=$(probe_tds 127.0.0.1 "$port")
           [ -z "$PJ" ] && PJ=$(probe_tls "$H" "$port" "") ;;
        *) PJ=$(probe_tls "$H" "$port" "$ST")
           # A dual-stack wildcard may only accept on one family (or the host
           # may have no ::1 at all): retry the other.
           case "$PJ:$H" in
             *'"ok":false'*:127.0.0.1) PJ=$(probe_tls '[::1]' "$port" "$ST") ;;
             *'"ok":false'*:'[::1]') PJ=$(probe_tls 127.0.0.1 "$port" "$ST"); H=127.0.0.1 ;;
           esac
           # Not TLS: SQL Server behind a port proxy (docker-proxy) or on a
           # port whose process name isn't visible.
           case "$PJ:$ST:$HAVE_PERL" in *'"ok":false'*::true) TJ=$(probe_tds "$H" "$port"); [ -n "$TJ" ] && PJ="$TJ" ;; esac ;;
      esac ;;
    esac
  fi
  E="{\"port\":$port,\"address\":$(jstr "$addr"),\"process\":$(jstr "${proc:-}"),\"exposed\":$ex"
  [ -n "$PJ" ] && E="$E,\"probe\":$PJ"
  jadd LISTEN_JSON "$E}"
done < "$TMPL"
rm -f "$TMPL"

# -------------------------------------------------------------- containers --
PROBE_SCRIPT="echo '== openssl'; openssl version 2>&1 | head -1; echo '== node'; node -p process.versions.openssl 2>&1 | head -1; echo '== python'; python3 -c 'import ssl;print(ssl.OPENSSL_VERSION)' 2>&1 | head -1; echo '== java'; java -version 2>&1 | head -1; echo '== go'; go version 2>&1 | head -1; echo '== libs'; ls /usr/lib/*/libssl.so.* /lib/*/libssl.so.* /usr/lib/libssl.so.* /lib/libssl.so.* 2>/dev/null | head -5"
# Parse PROBE_SCRIPT output (stdin) into JSON runtime objects (one per line).
parse_exec() {
  awk '
    /^== /{cur=substr($0,4); next}
    /not found|No such file|executable file/ {next}
    cur=="openssl" && /^(OpenSSL|LibreSSL) / {printf "{\"name\":\"%s\",\"version\":\"%s\",\"source\":\"exec\"}\n", tolower($1), $2; ossl=1}
    cur=="node" && /^[0-9]+\.[0-9]+/ {printf "{\"name\":\"node\",\"tlsLibrary\":\"OpenSSL %s\",\"source\":\"exec\"}\n", $1}
    cur=="python" && /(OpenSSL|LibreSSL) [0-9]/ {match($0,/(OpenSSL|LibreSSL) [^ ]+/); printf "{\"name\":\"python\",\"tlsLibrary\":\"%s\",\"source\":\"exec\"}\n", substr($0,RSTART,RLENGTH)}
    cur=="java" && /version "/ {match($0,/"[^"]+"/); printf "{\"name\":\"java\",\"version\":\"%s\",\"source\":\"exec\"}\n", substr($0,RSTART+1,RLENGTH-2)}
    cur=="go" && /go[0-9]+\.[0-9]+/ {match($0,/go[0-9]+\.[0-9]+(\.[0-9]+)?/); printf "{\"name\":\"go\",\"version\":\"%s\",\"source\":\"exec\"}\n", substr($0,RSTART+2,RLENGTH-2)}
    cur=="libs" && !ossl && /libssl\.so\.(1\.0|1\.1)/ {match($0,/so\.1\.[01]/); printf "{\"name\":\"openssl\",\"version\":\"%s\",\"source\":\"exec\"}\n", substr($0,RSTART+3,3); ossl=1}
  '
}
# Runtime versions advertised in an image's ENV (official images set these).
env_runtimes() {
  awk -F= '
    $1=="OPENSSL_VERSION"{n="openssl"} $1=="JAVA_VERSION"{n="java"} $1=="NODE_VERSION"{n="node"}
    $1=="PYTHON_VERSION"{n="python"} $1=="GOLANG_VERSION"||$1=="GO_VERSION"{n="go"}
    $1=="DOTNET_VERSION"||$1=="ASPNET_VERSION"{n="dotnet"} $1=="RUBY_VERSION"{n="ruby"} $1=="PHP_VERSION"{n="php"}
    n!="" && $2!="" {gsub(/"/,"",$2); printf "{\"name\":\"%s\",\"version\":\"%s\",\"source\":\"image-env\"}\n", n, $2} {n=""}'
}
ENGINES_JSON=""; ITEMS_JSON=""
scan_engine() {
  # $1 = docker | podman
  _e="$1"
  _ver=$("$_e" version --format '{{.Server.Version}}' 2>/dev/null | head -1)
  [ -z "$_ver" ] && _ver=$("$_e" version --format '{{.Client.Version}}' 2>/dev/null | head -1)
  "$_e" ps -q >/dev/null 2>&1 || return 0
  _os=$("$_e" info --format '{{.OSType}}' 2>/dev/null | head -1)
  _remote=""; _rtls=null
  if [ "$_e" = docker ]; then
    # A dockerd TCP listener: 2375 is plaintext by convention, 2376 TLS.
    case "$LISTEN_RAW" in
      *"2375 "*) _remote="tcp://0.0.0.0:2375"; _rtls=false ;;
      *"2376 "*) _remote="tcp://0.0.0.0:2376"; _rtls=true ;;
    esac
    if [ -r /etc/docker/daemon.json ] && grep -q 'tcp://' /etc/docker/daemon.json; then
      _remote=$(grep -oE 'tcp://[^"]+' /etc/docker/daemon.json | head -1)
      grep -qE '"tlsverify" *: *true' /etc/docker/daemon.json && _rtls=true || _rtls=false
    fi
  fi
  jadd ENGINES_JSON "{\"name\":\"$_e\",\"version\":$(jstr "$_ver"),\"osType\":$(jstr "${_os:-linux}"),\"remoteApi\":$(jstr "$_remote"),\"remoteApiTls\":$_rtls}"
  "$_e" ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Ports}}|{{.State}}' 2>/dev/null | head -50 > "${TMPDIR:-/tmp}/qw-ct.$$"
  while IFS='|' read -r cid cname cimg cports cstate; do
    [ -n "${cid:-}" ] || continue
    RTS=""
    _envr=$("$_e" image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cimg" 2>/dev/null | env_runtimes)
    _exr=""
    if [ "$QW_MODE" = active ] && [ "$QW_CONTAINER_EXEC" != 0 ] && [ "${_os:-linux}" = linux ]; then
      _exr=$(run_to 20 "$_e" exec "$cid" sh -c "$PROBE_SCRIPT" 2>/dev/null | parse_exec)
    fi
    for line in $(printf '%s\n%s\n' "$_exr" "$_envr" | tr ' ' '\001'); do
      line=$(printf '%s' "$line" | tr '\001' ' ')
      n=$(printf '%s' "$line" | sed -n 's/^{"name":"\([^"]*\)".*/\1/p')
      # exec results win over image ENV for the same runtime
      case ",$SEEN_RT," in *",$n,"*) continue ;; esac
      SEEN_RT="${SEEN_RT:-},$n"
      jadd RTS "$line"
    done
    SEEN_RT=""
    jadd ITEMS_JSON "{\"name\":$(jstr "$cname"),\"image\":$(jstr "$cimg"),\"engine\":\"$_e\",\"ports\":$(jstr "$cports"),\"state\":$(jstr "$cstate"),\"runtimes\":[$RTS]}"
  done < "${TMPDIR:-/tmp}/qw-ct.$$"
  rm -f "${TMPDIR:-/tmp}/qw-ct.$$"
}
SEEN_RT=""
have docker && scan_engine docker
have podman && scan_engine podman
if have crictl; then
  CV=$(crictl version 2>/dev/null | awk -F': *' '/RuntimeVersion/{print $2}')
  if [ -n "$CV" ]; then
    jadd ENGINES_JSON "{\"name\":\"containerd\",\"version\":$(jstr "$CV"),\"osType\":\"linux\"}"
    for cid in $(crictl ps -q 2>/dev/null | head -50); do
      meta=$(crictl inspect -o go-template --template '{{.status.metadata.name}}|{{.status.image.image}}|{{.status.state}}' "$cid" 2>/dev/null)
      cname=${meta%%|*}; rest=${meta#*|}; cimg=${rest%%|*}; cstate=${rest#*|}
      [ -n "$cname" ] && jadd ITEMS_JSON "{\"name\":$(jstr "$cname"),\"image\":$(jstr "$cimg"),\"engine\":\"containerd\",\"state\":$(jstr "$cstate"),\"runtimes\":[]}"
    done
  fi
fi
CONTAINERS_JSON=""
[ -n "$ENGINES_JSON$ITEMS_JSON" ] && CONTAINERS_JSON="\"containers\":{\"engines\":[$ENGINES_JSON],\"items\":[$ITEMS_JSON]},"

# ---------------------------------------------------------------- runtimes --
RT_JSON=""
add_rt() { jadd RT_JSON "{\"name\":$(jstr "$1"),\"version\":$(jstr "$2"),\"tlsLibrary\":$(jstr "$3"),\"path\":$(jstr "$4"),\"source\":$(jstr "$5")}"; }
# Every distinct openssl binary on PATH-ish locations (macOS: LibreSSL in
# /usr/bin, Homebrew OpenSSL elsewhere).
for ob in "$OPENSSL_BIN" /usr/bin/openssl /usr/local/bin/openssl /opt/homebrew/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
  [ -n "$ob" ] && [ -x "$ob" ] || continue
  case " ${SEEN_OB:-} " in *" $ob "*) continue ;; esac
  SEEN_OB="${SEEN_OB:-} $ob"
  v=$("$ob" version 2>/dev/null | head -1)
  case "$v" in OpenSSL*|LibreSSL*) add_rt "$(printf '%s' "$v" | awk '{print tolower($1)}')" "$(printf '%s' "$v" | awk '{print $2}')" "" "$ob" path ;; esac
done
if [ "$OSKIND" = linux ] && have ldconfig; then
  for lib in $(ldconfig -p 2>/dev/null | awk '/libssl\.so\.(1\.0|1\.1)/{print $NF}' | sort -u); do
    add_rt openssl "$(printf '%s' "$lib" | sed -n 's/.*libssl\.so\.\(1\.[01]\).*/\1/p')" "" "$lib" path
  done
fi
if [ "$QW_SKIP_BUNDLED" != 1 ]; then
  # Applications that ship their own libcrypto (only legacy majors are
  # versioned in the file name; 3.x builds are covered by `openssl version`).
  if [ "$OSKIND" = macos ]; then BROOTS="/Applications /usr/local/lib /opt"; else BROOTS="/opt /usr/local /srv"; fi
  for f in $(find $BROOTS -maxdepth 7 \( -name 'libcrypto.so.1.*' -o -name 'libcrypto.1.*.dylib' -o -name 'libcrypto-1_1*' \) 2>/dev/null | head -100 | tr ' ' '\001'); do
    f=$(printf '%s' "$f" | tr '\001' ' ')
    v=$(printf '%s' "$f" | sed -n 's/.*libcrypto[.-]\(1[._][01]\).*/\1/p' | tr '_' '.')
    add_rt openssl "$v" "" "$f" bundled
  done
fi
if have node; then
  nv=$(node -p "process.version+' '+process.versions.openssl" 2>/dev/null)
  [ -n "$nv" ] && add_rt node "${nv%% *}" "OpenSSL ${nv#* }" "$(command -v node)" path
fi
if have python3; then
  pv=$(python3 -c 'import ssl,sys;print(sys.version.split()[0]+"|"+ssl.OPENSSL_VERSION)' 2>/dev/null)
  [ -n "$pv" ] && add_rt python "${pv%%|*}" "${pv#*|}" "$(command -v python3)" path
fi
if have go; then gv=$(go version 2>/dev/null | awk '{print $3}'); [ -n "$gv" ] && add_rt go "$gv" "" "$(command -v go)" path; fi
for rf in /usr/lib/jvm/*/release /Library/Java/JavaVirtualMachines/*/Contents/Home/release /opt/java/*/release ${JAVA_HOME:+"$JAVA_HOME/release"}; do
  [ -r "$rf" ] || continue
  jv=$(sed -n 's/^JAVA_VERSION="\{0,1\}\([^"]*\)"\{0,1\}/\1/p' "$rf" | head -1)
  [ -n "$jv" ] && add_rt java "$jv" "" "$(dirname "$rf")" path
done
for d in /usr/share/dotnet/shared/Microsoft.NETCore.App/* /usr/lib/dotnet/shared/Microsoft.NETCore.App/* /usr/local/share/dotnet/shared/Microsoft.NETCore.App/*; do
  [ -d "$d" ] && add_rt dotnet "$(basename "$d")" "" "$d" path
done

# ------------------------------------------------------------------ report --
# (Optional sections are assembled up front: `${v:+"..."}` with escaped quotes
# is not portable across sh implementations.)
SVC_JSON=""; [ -n "$SSHD_JSON" ] && SVC_JSON="\"serviceConfig\":{$SSHD_JSON},"
SB_PART=""; [ -n "$SB_JSON" ] && SB_PART="\"secureBoot\":$SB_JSON,"
MB_PART=""; [ -n "$MB_JSON" ] && MB_PART="\"measuredBoot\":$MB_JSON,"
OSC_PART=""; [ -n "$OSC_JSON" ] && OSC_PART="\"osCrypto\":$OSC_JSON,"
TLS_PART=""; [ -n "$TLS_JSON" ] && TLS_PART="\"tlsConfig\":$TLS_JSON,"
PAYLOAD="{\"hostname\":$(jstr "$HOST"),\"os\":$(jstr "$OSV"),\"osKind\":\"$OSKIND\",\"agentVersion\":\"$AGENT_VERSION\",\"scanMode\":\"$QW_MODE\",
\"platform\":{\"family\":\"$OSKIND\",\"build\":$(jstr "$(uname -r)"),\"arch\":$(jstr "$ARCH"),\"virtualMachine\":$VIRT,\"elevated\":$IS_ROOT},
\"tpm\":$TPM_JSON,
$SB_PART
$MB_PART
\"diskEncryption\":$DE_JSON,
$OSC_PART
$TLS_PART
$SVC_JSON
$CONTAINERS_JSON
\"listeners\":[$LISTEN_JSON],
\"connections\":[$PEERS_JSON],
\"runtimes\":[$RT_JSON],
\"sshHostKeys\":[$SSH_JSON],
\"warnings\":[$WARN]}"

[ -n "$QW_OUT" ] && printf '%s\n' "$PAYLOAD" > "$QW_OUT"
if [ "$QW_DRYRUN" = 1 ]; then
  printf '%s\n' "$PAYLOAD" | ( have jq && jq . || cat )
  exit 0
fi
echo "QuantaWatch agent $AGENT_VERSION - $HOST ($OSV), $QW_MODE mode"
CURL_K=""; [ "$QW_INSECURE" = 1 ] && CURL_K="-k"
# shellcheck disable=SC2086
if printf '%s' "$PAYLOAD" | curl -fsS $CURL_K -X POST "${QW_URL%/}/api/endpoints/report" \
     -H "Content-Type: application/json" -H "X-QW-Agent-Token: $QW_TOKEN" --data-binary @-; then
  echo; echo "  -> reported to $QW_URL"
else
  echo "report failed" >&2; exit 3
fi
