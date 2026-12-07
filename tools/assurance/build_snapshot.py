#!/usr/bin/env python3
"""Build the cryptographic-module assurance snapshot shipped in qw-assurance.

Reads the curated seed (tools/assurance/seed.json: which certificates, how they
map to library families, normalized versions for matching) and fetches every
certificate's *facts* from the authoritative public source at build time:

* NIST CMVP certificate pages (FIPS 140-2 / 140-3): status, sunset date,
  historical reason, standard, module name, vendor, level, type, embodiment,
  caveat, validation dates, lab and the CAVP algorithm certificates cited.
  https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/<N>
* Common Criteria portal certified-products CSV:
  https://www.commoncriteriaportal.org/products/certified_products.csv
* ENISA EUCC certificate register detail pages:
  https://certification.enisa.europa.eu/certificates/<id>_en

With --register-out it also builds the *full register index*
(crates/qw-assurance/data/register-index.json.gz): every entry of the public
registers, from list / search pages rather than one request per certificate:

* NIST CMVP validated-modules advanced search, one request per
  status (Active / Historical / Revoked) x standard (FIPS 140-1 / 140-2 /
  140-3) and per status x overall level (1-4) -- each answer is the complete
  result list on one page: certificate number, vendor, module name, module
  type, validation dates (status, standard and level come from the filter).
* NIST CMVP "Modules In Process" and "Implementation Under Test" lists.
* Common Criteria portal certified_products.csv (active) and
  certified_products-archived.csv (archived).
* ENISA EUCC register: the paged certificate list plus one detail page per
  certificate (holder, product, version, validity) -- a few hundred at most.

About 30 requests plus the EUCC detail pages. Standard library only. Requests
are spaced (--delay, default 1 s) and can be served from / saved to a cache
directory (--cache) so a rebuild does not hit the sources again. Output is
deterministic for the same inputs and --retrieved date (the gzip header carries
no timestamp or file name).

    python3 tools/assurance/build_snapshot.py \
        --out crates/qw-assurance/data/assurance-snapshot.json \
        --register-out crates/qw-assurance/data/register-index.json.gz \
        [--cache /tmp/qw-assurance-cache] [--retrieved 2026-12-02]

Either output may be given alone.

Terms: NIST web content is public information and may be copied with credit
(https://www.nist.gov/oism/copyrights); the CC portal marks its pages public
domain; ENISA permits reproduction with source acknowledgement
(https://certification.enisa.europa.eu/legal-notice_en). Vendor Security
Policies are only linked, never copied.
"""

import argparse
import csv
import datetime as dt
import gzip
import html
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

UA = "quantawatch-assurance-snapshot/1 (+https://github.com/dyber-pqc/QuantaWatch)"
CMVP = "https://csrc.nist.gov/projects/cryptographic-module-validation-program"
CMVP_CERT = CMVP + "/certificate/{}"
CMVP_SP = ("https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/"
           "documents/security-policies/140sp{}.pdf")
CAVP_DETAIL = ("https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/"
               "details?source={}&number={}")
CC_CSV = "https://www.commoncriteriaportal.org/products/certified_products.csv"
EUCC = "https://certification.enisa.europa.eu/certificates/{}_en"

SOURCES = [
    {"id": "nist-cmvp", "name": "NIST Cryptographic Module Validation Program (CMVP) certificates",
     "url": CMVP + "/validated-modules", "terms": "NIST web information is public and may be distributed or copied; credit requested. Vendor Security Policy PDFs are vendor-copyrighted and only linked.",
     "terms_url": "https://www.nist.gov/oism/copyrights"},
    {"id": "nist-cavp", "name": "NIST Cryptographic Algorithm Validation Program (CAVP) references (as cited on CMVP certificates)",
     "url": "https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/validation-search",
     "terms": "As NIST CMVP.", "terms_url": "https://www.nist.gov/oism/copyrights"},
    {"id": "cc-portal", "name": "Common Criteria Portal certified products (CSV)",
     "url": CC_CSV, "terms": "Portal pages are marked public domain; certification reports and security targets belong to the schemes and vendors and are only linked.",
     "terms_url": "https://www.commoncriteriaportal.org/"},
    {"id": "enisa-eucc", "name": "ENISA EUCC certificate register",
     "url": "https://certification.enisa.europa.eu/certificates_en",
     "terms": "Reproduction authorised provided the source is acknowledged (ENISA legal notice 1.2).",
     "terms_url": "https://certification.enisa.europa.eu/legal-notice_en"},
]

LABELS = ["Module Name", "Standard", "Status", "Historical Reason", "Revoked Reason", "Sunset Date",
          "Overall Level", "Caveat", "Security Level Exceptions", "Module Type", "Embodiment",
          "Description", "Tested Configuration(s)", "Approved Algorithms", "Allowed Algorithms",
          "Allowed Algorithms (Not Approved)", "Other Algorithms",
          "Non-Approved Algorithms Allowed in the Approved Mode of Operation",
          "Software Versions", "Hardware Versions", "Firmware Versions",
          "Software Version", "Hardware Version", "Firmware Version"]


class Fetcher:
    def __init__(self, cache, delay):
        self.cache = cache
        self.delay = delay
        self.fetched = 0
        if cache:
            os.makedirs(cache, exist_ok=True)

    def get(self, url, cache_name):
        path = os.path.join(self.cache, cache_name) if self.cache else None
        if path and os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        if self.fetched:
            time.sleep(self.delay)
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=90) as r:
                    text = r.read().decode("utf-8", "replace")
                break
            except urllib.error.HTTPError as e:
                # 429 / 5xx: back off (the CSRC front end sheds bursts with 503).
                if e.code not in (429, 500, 502, 503, 504) or attempt == 3:
                    raise
                time.sleep(10 * (attempt + 1))
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                # DNS / connection hiccups: back off and retry.
                if attempt == 3:
                    raise
                time.sleep(10 * (attempt + 1))
        self.fetched += 1
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        return text


def iso(d):
    if not d:
        return None
    d = d.strip()
    for f in ("%m/%d/%Y", "%d/%m/%Y", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(d, f).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return d


def clean(x):
    x = re.sub(r"<[^>]+>", " ", x)
    return re.sub(r"\s+", " ", html.unescape(x)).strip()


def lines(s):
    t = re.sub(r"<script.*?</script>|<style.*?</style>", "", s, flags=re.S)
    t = html.unescape(re.sub(r"<[^>]+>", "\n", t))
    return [l.strip() for l in t.split("\n") if l.strip()]


def parse_cmvp(s):
    d = {}
    L = lines(s)
    if "Details" not in L:
        raise ValueError("no Details section (not a certificate page?)")
    a = L.index("Details")
    vend = [i for i, l in enumerate(L) if l == "Vendor" and i > a]
    rel = L.index("Related Files") if "Related Files" in L else len(L)
    end = vend[0] if vend else rel
    cur = None
    for l in L[a + 1:end]:
        if l in LABELS:
            cur = l
            d.setdefault(cur, [])
        elif cur:
            d[cur].append(l)
    out = {k: " ".join(v) for k, v in d.items() if k not in ("Approved Algorithms",)}
    cavp = sorted(set(re.findall(r"\b([AC]\d{1,5})\b", " ".join(d.get("Approved Algorithms", [])))),
                  key=lambda x: (x[0], int(x[1:])))
    out["cavp"] = cavp
    out["vendor"] = L[vend[0] + 1] if vend and vend[0] + 1 < len(L) else None
    h = re.search(r'id="validation-history-table".*?<tbody>(.*?)</tbody>', s, re.S)
    hist = []
    if h:
        for r in re.findall(r"<tr[^>]*>(.*?)</tr>", h.group(1), re.S):
            hist.append([clean(t) for t in re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)])
    out["history"] = hist
    return out


def page_versions(d):
    parts = []
    for k, lab in (("Software Versions", "SW"), ("Software Version", "SW"),
                   ("Hardware Versions", "HW"), ("Hardware Version", "HW"),
                   ("Firmware Versions", "FW"), ("Firmware Version", "FW")):
        v = d.get(k)
        if v:
            v = re.sub(r"\s*Product URL.*$", "", v).strip()
            parts.append(v if lab == "SW" else f"{lab} {v}")
    return "; ".join(parts) if parts else None


def norm_status(s):
    s = (s or "").strip().lower()
    return s if s in ("active", "historical", "revoked") else "unknown"


def norm_embodiment(e):
    if not e:
        return None
    k = re.sub(r"[^a-z]", "", e.lower())
    return {"multichipstandalone": "Multi-Chip Standalone", "multichipstand": "Multi-Chip Standalone",
            "multichipembedded": "Multi-Chip Embedded", "multichipembed": "Multi-Chip Embedded",
            "singlechip": "Single-Chip"}.get(k, e)


def fips_module(entry, fetch, retrieved):
    n = entry["cert"]
    url = CMVP_CERT.format(n)
    d = parse_cmvp(fetch.get(url, f"cert{n}.html"))
    stated = page_versions(d)
    vsrc = "certificate_page"
    if not stated and entry.get("sp_versions"):
        stated, vsrc = entry["sp_versions"], "security_policy"
    hist = d.get("history") or []
    std = (d.get("Standard") or "").replace("FIPS ", "FIPS ").strip()
    m = {
        "id": f"cmvp-{n}",
        "program": "fips140",
        "certificate": n,
        "family": entry["family"],
        "standard": re.sub(r"\s+", " ", std) or None,
        "status": norm_status(d.get("Status")),
        "sunset_date": iso(d.get("Sunset Date")),
        "historical_reason": d.get("Historical Reason") or d.get("Revoked Reason"),
        "validation_date": iso(hist[0][0]) if hist else None,
        "last_update_date": iso(hist[-1][0]) if hist else None,
        "vendor": d.get("vendor"),
        "module_name": d.get("Module Name"),
        "versions_stated": stated,
        "versions_source": vsrc if stated else None,
        "versions": [v.lower() for v in entry.get("versions", [])],
        "level": d.get("Overall Level"),
        "module_type": d.get("Module Type"),
        "embodiment": norm_embodiment(d.get("Embodiment")),
        "caveat": d.get("Caveat"),
        "lab": hist[0][2] if hist and len(hist[0]) > 2 else None,
        "cavp": [{"id": c, "url": CAVP_DETAIL.format(c[0], c[1:])} for c in d.get("cavp", [])],
        "source_url": url,
        "security_policy_url": CMVP_SP.format(n),
        "retrieved": retrieved,
    }
    return {k: v for k, v in m.items() if v not in (None, [], "")}


def cc_modules(seed, fetch, retrieved):
    text = fetch.get(CC_CSV, "cc_products.csv")
    rows = list(csv.DictReader(io.StringIO(text.lstrip("﻿"))))
    out = []
    for e in seed:
        mine = [r for r in rows if r["Certification Report URL"].split("/")[-1] == e["report_file"]]
        if not mine:
            print(f"  CC: '{e['report_file']}' not in the active list; skipped", file=sys.stderr)
            continue
        x = mine[0]
        maint = sorted({(iso(r["Maintenance Date"]), html.unescape(r["Maintenance Title"]))
                        for r in mine if r["Maintenance Date"]})
        cid = e.get("certificate")
        m = {
            "id": "cc-" + (cid or e["portal_id"]).lower().replace(" ", "-"),
            "program": "cc",
            "certificate": cid,
            "portal_id": e["portal_id"],
            "family": e["family"],
            "standard": "Common Criteria",
            # Listed in the portal's *active* certified-products CSV.
            "status": "active",
            "sunset_date": iso(x["Archived Date"]),
            "validation_date": iso(x["Certification Date"]),
            "vendor": html.unescape(x["Manufacturer"]),
            "module_name": html.unescape(x["Name"]),
            "versions": [v.lower() for v in e.get("versions", [])],
            "versions_source": "product_name" if e.get("versions") else None,
            "level": x["Assurance Level"],
            "scheme": x["Scheme"],
            "protection_profiles": html.unescape(x["Protection Profile(s)"]) or None,
            "module_type": x["Category"],
            "maintenance": [{"date": d, "title": t} for d, t in maint] or None,
            "certification_report_url": x["Certification Report URL"],
            "security_target_url": x["Security Target URL"] or None,
            "source_url": CC_CSV,
            "retrieved": retrieved,
        }
        out.append({k: v for k, v in m.items() if v not in (None, [], "")})
    return out


def eucc_modules(seed, fetch, retrieved):
    out = []
    for e in seed:
        url = EUCC.format(e["slug"])
        s = fetch.get(url, f"enisa_{e['slug']}.html")
        s = s[s.find("<main"):]
        L = lines(s)

        def val(label):
            return L[L.index(label) + 1] if label in L and L.index(label) + 1 < len(L) else None

        validity = iso(val("Validity End Date"))
        m = {
            "id": "eucc-" + e["slug"],
            "program": "eucc",
            "certificate": val("Web Certificate ID") or e["slug"].upper(),
            "family": e["family"],
            "standard": "EUCC (Regulation (EU) 2024/482)" + (f"; {val('CC Version')}" if val("CC Version") else ""),
            # The register shows no status field; validity comes from the end date.
            "status": "active" if validity and validity >= retrieved else "unknown",
            "sunset_date": validity,
            "validation_date": iso(val("Date of Issuance")),
            "vendor": val("Name of the Holder"),
            "module_name": val("Name of Product"),
            "versions_stated": val("Version of Product"),
            "versions_source": "register_page",
            "versions": [v.lower() for v in e.get("versions", [])],
            "level": "; ".join(x for x in (val("Assurance Level"),
                                          f"AVA_VAN.{val('AVA_VAN Level')}" if val("AVA_VAN Level") else None,
                                          val("Package")) if x),
            "module_type": val("Type of Product"),
            "source_url": url,
            "retrieved": retrieved,
        }
        out.append({k: v for k, v in m.items() if v not in (None, [], "")})
    return out


# ---------------------------------------------------------------------------
# Full register index
# ---------------------------------------------------------------------------

CMVP_SEARCH = CMVP + "/validated-modules/search?SearchMode=Advanced&CertificateStatus={}&ValidationYear=0{}"
CMVP_MIP = CMVP + "/modules-in-process/modules-in-process-list"
CMVP_IUT = CMVP + "/modules-in-process/iut-list"
CC_CSV_ARCHIVED = "https://www.commoncriteriaportal.org/products/certified_products-archived.csv"
CC_FILES = "http://www.commoncriteriaportal.org:443/files/epfiles/"
EUCC_LIST = "https://certification.enisa.europa.eu/certificates_en?page={}"

# Column order of an index entry (rows are arrays; trailing nulls dropped).
REGISTER_FIELDS = ["register", "id", "vendor", "name", "standard", "status", "type", "level",
                   "date", "updated", "sunset", "detail", "url"]

REGISTER_SOURCES = [
    {"id": "nist-cmvp-search", "name": "NIST CMVP validated modules (advanced search: active, historical and revoked certificates)",
     "url": CMVP + "/validated-modules/search", "terms": SOURCES[0]["terms"], "terms_url": "https://www.nist.gov/oism/copyrights"},
    {"id": "nist-cmvp-mip", "name": "NIST CMVP Modules In Process list", "url": CMVP_MIP,
     "terms": "As NIST CMVP.", "terms_url": "https://www.nist.gov/oism/copyrights"},
    {"id": "nist-cmvp-iut", "name": "NIST CMVP Implementation Under Test list", "url": CMVP_IUT,
     "terms": "As NIST CMVP.", "terms_url": "https://www.nist.gov/oism/copyrights"},
    {"id": "cc-portal", "name": "Common Criteria Portal certified products (active and archived CSV)",
     "url": CC_CSV + " ; " + CC_CSV_ARCHIVED, "terms": SOURCES[2]["terms"], "terms_url": SOURCES[2]["terms_url"]},
    {"id": "enisa-eucc", "name": "ENISA EUCC certificate register", "url": SOURCES[3]["url"],
     "terms": SOURCES[3]["terms"], "terms_url": SOURCES[3]["terms_url"]},
]


def text(fragment):
    return clean(fragment or "")


def cmvp_search(fetch, status, extra, cache_name):
    """One advanced-search answer: {cert: row} with the page's own total checked."""
    s = fetch.get(CMVP_SEARCH.format(status, extra), cache_name)
    total = re.search(r'data-total-records="(\d+)"', s)
    rows = {}
    for m in re.finditer(r'<tr id="cert-row-(\d+)">(.*?)</tr>', s, re.S):
        i, r = m.group(1), m.group(2)

        def cell(name):
            c = re.search(r'id="cert-%s-%s"[^>]*>(.*?)</(?:td|a)>' % (name, i), r, re.S)
            return c.group(1) if c else ""

        cert = text(cell("number-link"))
        dates = [iso(text(d)) for d in re.split(r"<br\s*/?>", cell("validation-dates")) if text(d)]
        # Non-active searches add a status column (reusing the module-type
        # cell id); the Historical search also returns revoked certificates.
        cols = re.findall(r'id="cert-module-type-%s"[^>]*>(.*?)</td>' % i, r, re.S)
        rows[cert] = {
            "vendor": text(cell("vendor-name")),
            "name": text(cell("module-name")),
            "type": text(cols[0]) if cols and text(cols[0]) else None,
            "status": text(cols[1]).lower() if len(cols) > 1 and text(cols[1]) else status.lower(),
            "dates": sorted(dates),
        }
    if total and int(total.group(1)) != len(rows):
        raise SystemExit(f"CMVP search {status}{extra}: page says {total.group(1)} results, parsed {len(rows)}")
    return rows


def cmvp_register(fetch):
    out = {}
    for status in ("Active", "Historical", "Revoked"):
        for std in ("140-1", "140-2", "140-3"):
            for cert, r in cmvp_search(fetch, status, f"&Standard={std}",
                                       f"cmvp_{status.lower()}_{std}.html").items():
                r = dict(r, standard="FIPS " + std)
                if cert in out and out[cert] != r:
                    raise SystemExit(f"CMVP #{cert}: two searches disagree: {out[cert]} / {r}")
                out[cert] = r
    for status in ("Active", "Historical", "Revoked"):
        for level in ("1", "2", "3", "4"):
            for cert in cmvp_search(fetch, status, f"&OverallLevel={level}",
                                    f"cmvp_{status.lower()}_level{level}.html"):
                if cert in out:
                    out[cert]["level"] = level
    rows = []
    for cert in sorted(out, key=lambda c: int(c) if c.isdigit() else 0):
        r = out[cert]
        d = r["dates"]
        rows.append(["cmvp", cert, r["vendor"], r["name"], r["standard"], r["status"], r["type"],
                     r.get("level"), d[0] if d else None, d[-1] if len(d) > 1 else None])
    return rows


def table_rows(s):
    t = s[s.find("<tbody"):s.find("</tbody>")]
    for r in re.findall(r"<tr[^>]*>(.*?)</tr>", t, re.S):
        # Drop the "View Contacts" widget: only the vendor name is kept.
        r = re.sub(r"<a [^>]*ShowContacts.*?</a>|<div [^>]*collapse[^>]*>.*?</div>", "", r, flags=re.S)
        yield [text(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)]


def mip_register(fetch):
    rows = []
    for c in table_rows(fetch.get(CMVP_MIP, "cmvp_mip.html")):
        if len(c) < 4 or not c[0]:
            continue
        name, vendor, std, status = c[:4]
        m = re.search(r"\((\d{1,2}/\d{1,2}/\d{4})\)", status)
        rows.append(["cmvp-mip", None, vendor, name, std or None, "in_process", None, None,
                     iso(m.group(1)) if m else None, None, None,
                     "Modules In Process: " + re.sub(r"\s*\(\d{1,2}/\d{1,2}/\d{4}\)", "", status)])
    for c in table_rows(fetch.get(CMVP_IUT, "cmvp_iut.html")):
        if len(c) < 4 or not c[0]:
            continue
        name, vendor, std, date = c[:4]
        rows.append(["cmvp-iut", None, vendor, name, std or None, "in_process", None, None,
                     iso(date), None, None, "Implementation Under Test"])
    return sorted(rows, key=lambda r: (r[0], r[2].lower(), r[3].lower(), r[8] or ""))


def read_csv(text_):
    """The CC portal CSV as dicts. A few product names contain unquoted
    commas (or a stray quote), which splits them over extra columns: those
    columns are joined back into the name, and the repair is checked against
    the date column that must follow."""
    rows = list(csv.reader(io.StringIO(text_.lstrip("﻿"))))
    head, out = rows[0], []
    for r in rows[1:]:
        if not any(c.strip() for c in r):
            continue
        extra = len(r) - len(head)
        if extra > 0:
            r = [r[0], ",".join(r[1:2 + extra])] + r[2 + extra:]
        d = dict(zip(head, r))
        if len(r) != len(head) or not re.fullmatch(r"\d{2}/\d{2}/\d{4}", d["Certification Date"].strip()):
            print(f"  CC: skipped a malformed CSV row: {r[:3]}", file=sys.stderr)
            continue
        out.append(d)
    return out


def cc_register(fetch):
    rows = []
    for status, url, name in (("active", CC_CSV, "cc_products.csv"),
                              ("archived", CC_CSV_ARCHIVED, "cc_products_archived.csv")):
        groups = {}
        for r in read_csv(fetch.get(url, name)):
            key = (r["Name"], r["Manufacturer"], r["Certification Report URL"])
            groups.setdefault(key, []).append(r)
        for (pname, vendor, report), rs in groups.items():
            x = rs[0]
            maint = sorted(iso(r["Maintenance Date"]) for r in rs if r["Maintenance Date"])
            link = report.strip()
            if link.startswith(CC_FILES):
                link = link[len(CC_FILES):]  # the Rust side re-adds the portal prefix
            elif not link.startswith("http"):
                link = None
            rows.append(["cc", None, html.unescape(vendor), html.unescape(pname), "Common Criteria",
                         status, x["Category"] or None,
                         x["Assurance Level"] if x["Assurance Level"] not in ("", "None") else None,
                         iso(x["Certification Date"]), maint[-1] if maint else None,
                         iso(x["Archived Date"]), x["Scheme"] or None, link])
    return sorted(rows, key=lambda r: (r[5], r[2].lower(), r[3].lower(), r[8] or "", r[12] or ""))


def eucc_register(fetch, retrieved):
    slugs = []
    page = 0
    while True:
        s = fetch.get(EUCC_LIST.format(page), f"enisa_list_{page}.html")
        found = re.findall(r'href="/certificates/([a-z0-9-]+)_en"', s)
        new = [x for x in found if x not in slugs]
        slugs += new
        if not new or f'href="?page={page + 1}"' not in s or page > 50:
            break
        page += 1
    rows = []
    for slug in slugs:
        s = fetch.get(EUCC.format(slug), f"enisa_{slug}.html")
        s = s[s.find("<main"):]
        L = lines(s)

        def val(label):
            return L[L.index(label) + 1] if label in L and L.index(label) + 1 < len(L) else None

        end = iso(val("Validity End Date"))
        level = "; ".join(x for x in (val("Assurance Level"),
                                      f"AVA_VAN.{val('AVA_VAN Level')}" if val("AVA_VAN Level") else None)
                          if x) or None
        rows.append(["eucc", val("Web Certificate ID") or slug.upper(), val("Name of the Holder"),
                     val("Name of Product"), "EUCC", "active" if end and end >= retrieved else "expired",
                     val("Type of Product"), level, iso(val("Date of Issuance")), None, end,
                     val("Version of Product"), EUCC.format(slug)])
    return sorted(rows, key=lambda r: r[1])


def build_register(fetch, retrieved, out_path):
    entries = cmvp_register(fetch) + mip_register(fetch) + cc_register(fetch) + eucc_register(fetch, retrieved)
    for e in entries:
        while e and e[-1] in (None, ""):
            e.pop()
    counts = {}
    for e in entries:
        k = e[0] if e[0] != "cmvp" else f"cmvp-{e[5]}"
        k = k if e[0] not in ("cc", "eucc") else f"{e[0]}-{e[5]}"
        counts[k] = counts.get(k, 0) + 1
    index = {
        "schema": 1,
        "kind": "qw-assurance-register-index",
        "retrieved": retrieved,
        "generator": "tools/assurance/build_snapshot.py --register-out",
        "notes": [
            "Every entry of the listed public registers as of the retrieval date, read from their list / search pages.",
            "Registers carry no module versions: a name match says a certificate exists for a module of that name, not that a given version is validated.",
        ],
        "sources": [dict(s, retrieved=retrieved) for s in REGISTER_SOURCES],
        "counts": dict(sorted(counts.items())),
        "fields": REGISTER_FIELDS,
        "entries": entries,
    }
    raw = json.dumps(index, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(out_path, "wb") as f:
        f.write(gzip.compress(raw, compresslevel=9, mtime=0))
    print(f"wrote {out_path}: {len(entries)} entries {index['counts']}, "
          f"{len(raw)} bytes JSON, {os.path.getsize(out_path)} bytes gzip", file=sys.stderr)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seed", default=os.path.join(here, "seed.json"))
    ap.add_argument("--out", help="curated snapshot JSON to write")
    ap.add_argument("--register-out", help="full register index (.json.gz) to write")
    ap.add_argument("--cache", help="directory for fetched pages (read first, written on fetch)")
    ap.add_argument("--retrieved", default=dt.date.today().isoformat())
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between requests")
    ap.add_argument("--limit", type=int, help="only the first N FIPS certificates (smoke test)")
    a = ap.parse_args()
    if not a.out and not a.register_out:
        ap.error("give --out and/or --register-out")

    fetch = Fetcher(a.cache, a.delay)
    if a.register_out:
        build_register(fetch, a.retrieved, a.register_out)
    if not a.out:
        return

    with open(a.seed, encoding="utf-8") as f:
        seed = json.load(f)
    families = {f["id"] for f in seed["families"]}
    fips = seed["fips140"][: a.limit] if a.limit else seed["fips140"]
    modules = []
    for e in fips:
        assert e["family"] in families, e
        try:
            modules.append(fips_module(e, fetch, a.retrieved))
        except Exception as ex:  # keep going; report at the end
            print(f"  CMVP {e['cert']}: {ex}", file=sys.stderr)
    if not a.limit:
        modules += cc_modules(seed.get("cc", []), fetch, a.retrieved)
        modules += eucc_modules(seed.get("eucc", []), fetch, a.retrieved)
    for m in modules:
        assert m["family"] in families, m["id"]

    snap = {
        "schema": 1,
        "version": a.retrieved.replace("-", "."),
        "generated": a.retrieved,
        "generator": "tools/assurance/build_snapshot.py",
        "notes": [
            "Curated, not exhaustive: a library or device missing here is not evidence that it is unvalidated.",
            "Status is as of the retrieval date; use the online refresh (NIST certificate pages) for current status.",
            "Matching hints (families, aliases, normalized versions) are QuantaWatch curation; certificate facts come from the source pages.",
        ],
        "sources": [dict(s, retrieved=a.retrieved) for s in SOURCES],
        "families": seed["families"],
        "modules": sorted(modules, key=lambda m: (m["program"], m["family"], m["id"])),
    }
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(snap, f, indent=1, ensure_ascii=False, sort_keys=False)
        f.write("\n")
    by = {}
    for m in modules:
        by[m["program"]] = by.get(m["program"], 0) + 1
    print(f"wrote {a.out}: {len(modules)} modules {by}, {len(seed['families'])} families, "
          f"{fetch.fetched} fetched", file=sys.stderr)


if __name__ == "__main__":
    main()
