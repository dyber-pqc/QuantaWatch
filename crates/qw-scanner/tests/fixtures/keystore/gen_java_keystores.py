#!/usr/bin/env python3
"""Generate the SYNTHETIC JKS / JCEKS fixtures in this directory.

No JDK / keytool was available, so the keystores are assembled byte by byte
from the published formats, independently of the Rust code under test:

* keys and self-signed certificates come from the `openssl` CLI
  (`genpkey`, `req -x509`, `pkcs8 -nocrypt -outform DER`);
* JKS key protection (sun.security.provider.KeyProtector, OID
  1.3.6.1.4.1.42.2.17.1.1) uses Python's hashlib SHA-1;
* JCEKS key protection (PBEWithMD5AndTripleDES, OID 1.3.6.1.4.1.42.2.19.1,
  com.sun.crypto.provider.PBECipherCore) derives the key/IV with hashlib MD5
  and encrypts with `openssl enc -des-ede3-cbc -K .. -iv ..`;
* the trailing store integrity digest is
  SHA-1(UTF-16BE(password) || "Mighty Aphrodite" || preceding bytes).

Usage: python gen_java_keystores.py [OUT_DIR]   (OPENSSL env var overrides
the openssl binary). Every key is a throwaway and protects nothing.
"""

import hashlib
import os
import struct
import subprocess
import sys
import tempfile

PASSWORD = "qw-fixture-Passw0rd"
OPENSSL = os.environ.get("OPENSSL", "openssl")
TIMESTAMP_MS = 1_765_000_000_000  # fixed entry timestamp

JKS_MAGIC = 0xFEEDFEED
JCEKS_MAGIC = 0xCECECECE
OID_JKS_KP = "1.3.6.1.4.1.42.2.17.1.1"
OID_JCEKS_PBE = "1.3.6.1.4.1.42.2.19.1"


# --- minimal DER ------------------------------------------------------------

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for a in arcs[2:]:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.append(0x80 | (a & 0x7F))
            a >>= 7
        out.extend(reversed(chunk))
    return tlv(0x06, bytes(out))


def der_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")
    return tlv(0x02, b)


def seq(*parts):
    return tlv(0x30, b"".join(parts))


# --- openssl ----------------------------------------------------------------

def run(*args, stdin=None):
    return subprocess.run([OPENSSL, *args], input=stdin, check=True,
                          capture_output=True).stdout


def make_key(tmp, name, genpkey_args):
    pem = os.path.join(tmp, name + ".pem")
    run("genpkey", *genpkey_args, "-out", pem)
    pkcs8 = run("pkcs8", "-topk8", "-nocrypt", "-in", pem, "-outform", "DER")
    cert = run("req", "-x509", "-new", "-key", pem, "-subj",
               "/CN=qw-fixture-" + name + "/O=QuantaWatch test fixture",
               "-days", "3650", "-outform", "DER")
    return pkcs8, cert


# --- key protection ---------------------------------------------------------

def utf16be(pw):
    return pw.encode("utf-16-be")


def jks_protect(pkcs8, pw, salt):
    """sun.security.provider.KeyProtector.protect."""
    p = utf16be(pw)
    stream = b""
    d = salt
    while len(stream) < len(pkcs8):
        d = hashlib.sha1(p + d).digest()
        stream += d
    enc = bytes(a ^ b for a, b in zip(pkcs8, stream))
    check = hashlib.sha1(p + pkcs8).digest()
    alg = seq(oid(OID_JKS_KP), b"\x05\x00")
    return seq(alg, tlv(0x04, salt + enc + check))


def jceks_protect(pkcs8, pw, salt, iterations):
    """com.sun.crypto.provider.KeyProtector.protect (PBEWithMD5AndTripleDES)."""
    assert len(salt) == 8
    p = bytes(ord(c) & 0x7F for c in pw)
    s = bytearray(salt)
    if s[0:4] == s[4:8]:
        s[0:4] = s[0:4][::-1]
    derived = b""
    for i in range(2):
        h = bytes(s[i * 4:(i + 1) * 4])
        for _ in range(iterations):
            h = hashlib.md5(h + p).digest()
        derived += h
    key, iv = derived[:24], derived[24:32]
    enc = run("enc", "-des-ede3-cbc", "-K", key.hex(), "-iv", iv.hex(),
              stdin=pkcs8)
    params = seq(tlv(0x04, salt), der_int(iterations))
    alg = seq(oid(OID_JCEKS_PBE), params)
    return seq(alg, tlv(0x04, enc))


# --- keystore file ----------------------------------------------------------

def utf(s):
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


def keystore(magic, pw, key_entries, trusted):
    out = bytearray(struct.pack(">III", magic, 2,
                                len(key_entries) + len(trusted)))
    for alias, protected, chain in key_entries:
        out += struct.pack(">I", 1) + utf(alias) + struct.pack(">Q", TIMESTAMP_MS)
        out += struct.pack(">I", len(protected)) + protected
        out += struct.pack(">I", len(chain))
        for c in chain:
            out += utf("X.509") + struct.pack(">I", len(c)) + c
    for alias, c in trusted:
        out += struct.pack(">I", 2) + utf(alias) + struct.pack(">Q", TIMESTAMP_MS)
        out += utf("X.509") + struct.pack(">I", len(c)) + c
    out += hashlib.sha1(utf16be(pw) + b"Mighty Aphrodite" + bytes(out)).digest()
    return bytes(out)


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(
        os.path.abspath(__file__))
    with tempfile.TemporaryDirectory() as tmp:
        rsa, rsa_cert = make_key(tmp, "rsa2048", ["-algorithm", "RSA",
                                                  "-pkeyopt", "rsa_keygen_bits:2048"])
        ec, ec_cert = make_key(tmp, "p256", ["-algorithm", "EC",
                                             "-pkeyopt", "ec_paramgen_curve:P-256"])
        ed, ed_cert = make_key(tmp, "ed25519", ["-algorithm", "ED25519"])
        _, ca_cert = make_key(tmp, "trusted-ca", ["-algorithm", "EC",
                                                  "-pkeyopt", "ec_paramgen_curve:P-384"])

    jks = keystore(JKS_MAGIC, PASSWORD, [
        ("rsa-key", jks_protect(rsa, PASSWORD, bytes(range(1, 21))), [rsa_cert]),
        ("ec-key", jks_protect(ec, PASSWORD, bytes(range(21, 41))), [ec_cert]),
        ("ed25519-key", jks_protect(ed, PASSWORD, bytes(range(41, 61))), [ed_cert]),
    ], [("trusted-ca", ca_cert)])
    write(os.path.join(out_dir, "synthetic.jks"), jks)

    jceks = keystore(JCEKS_MAGIC, PASSWORD, [
        # Current JDKs default to 200 000 iterations (jdk.jceks.iterationCount);
        # 2 048 keeps the debug-build tests fast and exercises the same path.
        ("rsa-key", jceks_protect(rsa, PASSWORD, bytes.fromhex("a1b2c3d4e5f60718"),
                                  2_048), [rsa_cert]),
        # Equal salt halves: exercises the PBECipherCore salt-half reversal.
        ("ec-key", jceks_protect(ec, PASSWORD, bytes.fromhex("0102030401020304"),
                                 20), [ec_cert]),
        # A JCEKS store may also hold keys under the JKS key protector.
        ("ed25519-key", jks_protect(ed, PASSWORD, bytes(range(61, 81))), [ed_cert]),
    ], [("trusted-ca", ca_cert)])
    write(os.path.join(out_dir, "synthetic.jceks"), jceks)

    for name in ("synthetic.jks", "synthetic.jceks"):
        with open(os.path.join(out_dir, name), "rb") as f:
            print(hashlib.sha256(f.read()).hexdigest(), name)


if __name__ == "__main__":
    main()
