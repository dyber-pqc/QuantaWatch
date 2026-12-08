# RPM database fixtures

Real RPM databases taken from public base images, one per on-disk format the
scanner reads (`src/scanners/binary/rpmdb.rs`). They are stored
zstd-compressed (level 19) to keep the repository small; the tests decompress
them with `ruzstd`.

| Fixture | Format | Source image (linux/amd64) | Path in image |
|---|---|---|---|
| `ubi9-minimal.rpmdb.sqlite.zst` | SQLite (rpm 4.16+) | `registry.access.redhat.com/ubi9/ubi-minimal:latest` | `var/lib/rpm/rpmdb.sqlite` |
| `ubi8-minimal.Packages.zst` | Berkeley DB hash | `registry.access.redhat.com/ubi8/ubi-minimal:latest` | `var/lib/rpm/Packages` |
| `leap-15.6.Packages.db.zst` | NDB | `registry.opensuse.org/opensuse/leap:15.6` | `usr/lib/sysimage/rpm/Packages.db` |

## Provenance

Pulled on 2026-12-08 over the OCI distribution API with `pull_rpmdb.py`
(streams each layer and keeps only files under `var/lib/rpm/` and
`usr/lib/sysimage/rpm/`; nothing else is written to disk).

| Image | Index digest | linux/amd64 manifest digest | Layer |
|---|---|---|---|
| ubi9/ubi-minimal:latest | `sha256:8f9823218c47955ba8bb32eb9840a3c0ee5c95a026f301cc96d041afa9fec411` | `sha256:ad46a275b07f104fed21342bb7c84928d966aaf1d3dd280e384f734b6db8ad8d` | `sha256:37e6ece709553a41a568adc6b7d6d403df708d1face1f93b2dc00120a1047c16` |
| ubi8/ubi-minimal:latest | `sha256:4d017cb1be3b8696a6e61371a5e9e5979df879d13de9a9ff2675d43ba574bbec` | `sha256:a48d1e2b259e4c871729af6095cb254726a3410da2b8bfb3b15ce0f7f5961007` | `sha256:981897513091939630eebb805780dab46658d94603acee5f29af1f17b4d80a14` |
| opensuse/leap:15.6 | `sha256:e4d84bbc5e0fa0df64381e95ad7ea8e3867cc34f3b1d174e9948d0f559d223e2` | `sha256:a783ee8a37eef5e06dfd44c715ff5a228dfce4328415e5bc5651c9d99a95045d` | `sha256:ef34389a9be201425dad1e8c3a7b542e35a467008a9875fcb53b318e2bb9f4a8` |

SHA-256 of the files (uncompressed, then the committed `.zst`):

| File | Size | SHA-256 (uncompressed) | SHA-256 (`.zst`) |
|---|---|---|---|
| ubi9 `rpmdb.sqlite`, as shipped | 9,756,672 | `c1eab6ae27514985464eda4791185bca38fba4de45b0766283a70f911bcfb7a1` | (not committed) |
| ubi9 `rpmdb.sqlite`, trimmed | 532,480 | `dc9ccdd00372b30ec1c2206905a116021e001003966c5f2b51a622752ac884c2` | `a63257b85a558689ff9adc94c4ce3f4dd36c21eb2a408bafcc0dfb50382669d5` |
| ubi8 `Packages` | 4,915,200 | `f03dc911cd123b3aa5c73ffb65e81a0a230e4563a5a92ac64e7af3776d4f8c0b` | `f1ebd93b5409e0b40c26488cc9caf57d181f4d0a3a927f8bb9b18d2a6b94a327` |
| Leap `Packages.db` | 5,952,848 | `969b9d1f257c609f0bfdfeff6da12f77b0f17df2dc0dd005315f1baa6d44bce5` | `feb4d4421cb1c062c4917b25e2f32ddf567a99ba87e3ac43559e4d67ed92b688` |

### Trimming

* **SQLite (ubi9)** was trimmed with SQLite itself (Python's `sqlite3`
  module, SQLite 3.50.4): every row except 11 packages (`openssl-libs`,
  `openssl-fips-provider`, `openssl-fips-provider-so`, `gnutls`, `libgcrypt`,
  `nettle`, `crypto-policies`, `krb5-libs`, `bash` and the two `gpg-pubkey`
  entries) was deleted from `Packages` and from every index table, then
  `VACUUM` and `PRAGMA wal_checkpoint(TRUNCATE)`. The schema, the WAL journal
  mode and the header blobs are untouched.

  ```python
  keep = (2, 3, 11, 30, 32, 63, 64, 76, 77, 80, 81)   # hnum values
  for t in index_tables: db.execute(f'delete from "{t}" where hnum not in {keep}')
  db.execute(f"delete from Packages where hnum not in {keep}")
  db.commit(); db.execute("vacuum"); db.execute("pragma wal_checkpoint(TRUNCATE)")
  ```
* **Berkeley DB (ubi8)** and **NDB (Leap)** are the whole files as shipped.
  Neither `db_dump`/`db_load` nor `rpm` was available to rewrite them, and
  editing the page structure by hand would no longer be a real database, so
  they are kept complete and only compressed.

## Expected contents

`*.packages.tsv` lists every package (`name, epoch, version, release, arch`)
as read by `rpmdb_ref.py`, a separate Python reader written from the format
documentation (SQLite through Python's `sqlite3`; Berkeley DB hash and NDB
page walks). The Rust tests require the Rust reader to produce exactly the
same list. `gpg-pubkey` pseudo-packages have no arch (`None`).

Regenerate:

```sh
python -I pull_rpmdb.py registry.access.redhat.com ubi9/ubi-minimal latest out/ubi9
python -I rpmdb_ref.py sqlite out/ubi9/var__lib__rpm__rpmdb.sqlite
python -I rpmdb_ref.py bdb    out/ubi8/var__lib__rpm__Packages
python -I rpmdb_ref.py ndb    out/leap/usr__lib__sysimage__rpm__Packages.db
```

Red Hat Universal Base Image content is redistributable under the UBI EULA;
openSUSE Leap package metadata is from openSUSE's public registry. These files
contain package metadata only (names, versions, file lists, scriptlets) and,
in the `gpg-pubkey` entries, the distributions' public package-signing keys;
no private keys or credentials.
