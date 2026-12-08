"""Stream an image's layers from a registry and extract only the RPM database files."""
import hashlib, json, sys, tarfile, urllib.request, os

ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
WANT = ("var/lib/rpm/", "usr/lib/sysimage/rpm/")


def req(url, token=None, accept=ACCEPT):
    h = {"Accept": accept, "User-Agent": "rpmdb-fixture-fetch/1"}
    if token:
        h["Authorization"] = "Bearer " + token
    return urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=300)


def main(registry, repo, tag, outdir, token=None):
    r = req(f"https://{registry}/v2/{repo}/manifests/{tag}", token)
    body = r.read()
    top_digest = r.headers.get("Docker-Content-Digest") or "sha256:" + hashlib.sha256(body).hexdigest()
    m = json.loads(body)
    info = {"registry": registry, "repo": repo, "tag": tag, "index_digest": top_digest}
    if "manifests" in m:
        pick = [x for x in m["manifests"]
                if x.get("platform", {}).get("os") == "linux"
                and x.get("platform", {}).get("architecture") == "amd64"][0]
        info["manifest_digest"] = pick["digest"]
        r = req(f"https://{registry}/v2/{repo}/manifests/{pick['digest']}", token)
        m = json.loads(r.read())
    else:
        info["manifest_digest"] = top_digest
    info["layers"] = []
    info["files"] = []
    os.makedirs(outdir, exist_ok=True)
    for layer in m["layers"]:
        d = layer["digest"]
        info["layers"].append(d)
        r = req(f"https://{registry}/v2/{repo}/blobs/{d}", token, accept="*/*")
        with tarfile.open(fileobj=r, mode="r|*") as tf:
            for ti in tf:
                name = ti.name.lstrip("./")
                if not name.startswith(WANT):
                    continue
                if not ti.isfile():
                    print("non-file", name, ti.type, ti.linkname)
                    continue
                data = tf.extractfile(ti).read()
                base = name.replace("/", "__")
                with open(os.path.join(outdir, base), "wb") as f:
                    f.write(data)
                sha = hashlib.sha256(data).hexdigest()
                info["files"].append({"path": name, "size": len(data), "sha256": sha, "layer": d})
                print(name, len(data), sha)
    with open(os.path.join(outdir, "image.json"), "w", newline="") as f:
        json.dump(info, f, indent=2)
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:6])
