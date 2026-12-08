"""Reference (independent) reader for the three rpmdb formats: list NEVRA."""
import sqlite3, struct, sys


def header(blob):
    if len(blob) < 8:
        return None
    il, dl = struct.unpack(">II", blob[:8])
    ents = [struct.unpack(">IIiI", blob[8 + 16 * i: 24 + 16 * i]) for i in range(il)]
    data = blob[8 + 16 * il: 8 + 16 * il + dl]
    out = {}
    for tag, typ, off, cnt in ents:
        if typ == 6 and tag in (1000, 1001, 1002, 1022):
            out[tag] = data[off: data.index(b"\0", off)].decode()
        elif typ == 4 and tag == 1003:
            out[tag] = struct.unpack(">i", data[off: off + 4])[0]
    if 1000 not in out:
        return None
    return (out.get(1000), out.get(1003), out.get(1001), out.get(1002), out.get(1022))


def sqlite_blobs(path):
    c = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    return [b for (b,) in c.execute("select blob from Packages order by hnum")]


def bdb_blobs(path):
    d = open(path, "rb").read()
    e = "<" if struct.unpack("<I", d[12:16])[0] == 0x061561 else ">"
    psize = struct.unpack(e + "I", d[20:24])[0]
    last = struct.unpack(e + "I", d[32:36])[0]
    out = []
    for pg in range(1, last + 1):
        p = d[pg * psize:(pg + 1) * psize]
        if len(p) < 26 or p[25] not in (2, 13):
            continue
        n = struct.unpack(e + "H", p[20:22])[0]
        offs = [struct.unpack(e + "H", p[26 + 2 * i: 28 + 2 * i])[0] for i in range(n)]
        for i in range(1, n, 2):
            o = offs[i]
            if p[o] == 3:  # H_OFFPAGE
                pgno, tlen = struct.unpack(e + "II", p[o + 4: o + 12])
                buf = b""
                while pgno:
                    q = d[pgno * psize:(pgno + 1) * psize]
                    ln = struct.unpack(e + "H", q[22:24])[0]
                    buf += q[26:26 + ln]
                    pgno = struct.unpack(e + "I", q[16:20])[0]
                out.append(buf[:tlen])
            elif p[o] == 1:  # H_KEYDATA
                end = offs[i - 1] if i > 0 else psize
                out.append(p[o + 1:end])
    return out


def ndb_blobs(path):
    d = open(path, "rb").read()
    assert d[:4] == b"RpmP"
    npages = struct.unpack("<I", d[12:16])[0]
    out = []
    for off in range(32, npages * 4096, 16):
        magic, idx, blk, cnt = struct.unpack("<4sIII", d[off:off + 16])
        if magic != b"Slot" or idx == 0:
            continue
        bo = blk * 16
        bm, bidx, gen, blen = struct.unpack("<4sIII", d[bo:bo + 16])
        assert bm == b"BlbS" and bidx == idx
        out.append(d[bo + 16: bo + 16 + blen])
    return out


if __name__ == "__main__":
    kind, path = sys.argv[1], sys.argv[2]
    blobs = {"sqlite": sqlite_blobs, "bdb": bdb_blobs, "ndb": ndb_blobs}[kind](path)
    pk = [h for h in (header(b) for b in blobs) if h]
    for n, e, v, r, a in sorted(pk, key=lambda x: x[0]):
        print(f"{n}\t{'' if e is None else e}\t{v}\t{r}\t{a}")
    print("total", len(pk), file=sys.stderr)
