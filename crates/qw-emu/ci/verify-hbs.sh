#!/usr/bin/env bash
# Checks the emulation probes' LMS and XMSS signatures with independent
# implementations: pyhsslms (RFC 8554) and the XMSS reference code
# (RFC 8391). Both are pinned.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

QW_HBS_VECTORS="$work/v" cargo test -q -p qw-emu --release -- \
  hbs::tests::write_vectors_for_independent_verifiers --exact
ls -l "$work/v"

python3 -m venv "$work/venv"
"$work/venv/bin/pip" -q install 'pyhsslms==2.0.1'
"$work/venv/bin/python" -I - "$work/v" <<'PY'
import sys, pathlib, pyhsslms
d = pathlib.Path(sys.argv[1])
pk = pyhsslms.HssPublicKey.deserialize((d / "lms.pub").read_bytes())
sig = (d / "lms.sig").read_bytes()
msg = (d / "msg").read_bytes()
def ok(m):
    try:
        return bool(pk.verify(m, sig))
    except Exception:
        return False
assert ok(msg), "pyhsslms rejects the LMS signature"
assert not ok(msg + b"!"), "pyhsslms accepts a changed message"
print("LMS: pyhsslms verifies the signature and rejects a changed message")
PY

git clone -q https://github.com/XMSS/xmss-reference "$work/xmss"
git -C "$work/xmss" checkout -q 171ccbd26f098542a67eb5d2b128281c80bd71a6
cat > "$work/xmss/qw_open.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xmss.h"
static unsigned char *slurp(const char *p, long *n) {
  FILE *f = fopen(p, "rb");
  if (!f) { perror(p); exit(2); }
  fseek(f, 0, SEEK_END); *n = ftell(f); rewind(f);
  unsigned char *b = malloc(*n + 1);
  if (fread(b, 1, *n, f) != (size_t)*n) exit(2);
  fclose(f);
  return b;
}
int main(int argc, char **argv) {
  long pkn, sn, mn;
  unsigned char *pk = slurp(argv[1], &pkn), *s = slurp(argv[2], &sn), *m = slurp(argv[3], &mn);
  if (argc > 4) m[0] ^= 1;
  unsigned long long smlen = sn + mn, mlen;
  unsigned char *sm = malloc(smlen), *out = malloc(smlen);
  memcpy(sm, s, sn); memcpy(sm + sn, m, mn);
  return xmss_sign_open(out, &mlen, sm, smlen, pk) == 0 ? 0 : 1;
}
C
(cd "$work/xmss" && gcc -O2 -o qw_open qw_open.c params.c hash.c fips202.c \
  hash_address.c randombytes.c wots.c xmss.c xmss_core.c xmss_commons.c utils.c -lcrypto)
"$work/xmss/qw_open" "$work/v/xmss.pub" "$work/v/xmss.sig" "$work/v/msg" \
  || { echo "XMSS reference rejects the XMSS signature"; exit 1; }
if "$work/xmss/qw_open" "$work/v/xmss.pub" "$work/v/xmss.sig" "$work/v/msg" flip; then
  echo "XMSS reference accepts a changed message"; exit 1
fi
echo "XMSS: the reference implementation verifies the signature and rejects a changed message"
