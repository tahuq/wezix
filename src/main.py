"""wezix: gzip watch.

Inspects gzip files (and tar archives inside them) member by member and
reports timestamps, ratios, truncation and unsafe tar entries.

>>> import gzip, io, tarfile
>>> raw = gzip.compress(b"hello" * 10, mtime=0)
>>> m, data = members(raw)
>>> (m[0]["mtime"], m[0]["out"], data == b"hello" * 10, m[0]["eof"])
(0, 50, True, True)
>>> members(raw[:-4])[0][0]["eof"]
False
>>> buf = io.BytesIO()
>>> with tarfile.open(fileobj=buf, mode="w") as t:
...     ti = tarfile.TarInfo("../x"); t.addfile(ti, io.BytesIO(b""))
>>> [(lv, n) for lv, _, n in tar_findings(buf.getvalue(), 1)]
[('WARN', 1)]
>>> safe("../a/../b"), safe("/etc/x")
('a/b', 'etc/x')
>>> run([])
2
"""
import datetime as dt
import gzip
import io
import json
import sys
import tarfile
import time
import zlib

VERSION = "0.3.7"

CAP = 256 * 1024 * 1024
OS = {0: "FAT", 3: "Unix", 7: "Macintosh", 11: "NTFS", 255: "unknown"}


def safe(name):
    return "/".join(p for p in name.replace("\\", "/").split("/") if p not in ("", ".", ".."))


def members(raw):
    """Split raw gzip bytes into members. Returns (info list, concatenated output)."""
    pos, infos, out = 0, [], []
    while pos < len(raw):
        if raw[pos:pos + 2] != b"\x1f\x8b":
            infos.append({"pos": pos, "garbage": len(raw) - pos})
            break
        h = raw[pos:pos + 10]
        info = {"pos": pos, "method": h[2], "flags": h[3], "mtime": int.from_bytes(h[4:8], "little"), "os": h[9], "eof": False, "out": 0, "in": 0}
        d = zlib.decompressobj(31)
        try:
            data = d.decompress(raw[pos:], CAP)
        except zlib.error as e:
            info["error"] = str(e)
            infos.append(info)
            break
        info.update(out=len(data), eof=d.eof, capped=bool(d.unconsumed_tail))
        info["in"] = len(raw) - pos - len(d.unused_data) - len(d.unconsumed_tail)
        out.append(data)
        infos.append(info)
        if not d.eof or d.unconsumed_tail:
            break
        pos += info["in"]
    return infos, b"".join(out)


def tar_findings(data, start):
    """Return [(level, message, entry_number)] for tar entries, numbered from start."""
    res, n = [], start - 1
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
        for m in t:
            n += 1
            bad = []
            if m.name.startswith("/") or ".." in m.name.split("/"):
                bad.append(("WARN", "entries with ../ in the name can write outside the target directory (zip slip): %s" % m.name))
            if m.mode & 0o6000:
                bad.append(("WARN", "%s has setuid or setgid set (mode %04o); tar stores Unix permissions and owners that zip usually does not" % (m.name, m.mode & 0o7777)))
            res += [(lv, msg, n) for lv, msg in bad] or [("OK", "tar entry %s, mode %04o, owner %s" % (m.name, m.mode & 0o7777, m.uname or m.uid), n)]
    return res


def inspect(raw):
    """Return [(level, message, entry_number)] for a gzip file's bytes."""
    infos, data = members(raw)
    res = []
    for n, i in enumerate(infos, 1):
        if "garbage" in i:
            res.append(("WARN", "%d bytes of trailing data after the last gzip member" % i["garbage"], n))
            continue
        if "error" in i:
            res.append(("WARN", "member at offset %d is corrupt: %s" % (i["pos"], i["error"]), n))
            continue
        issues = []
        if i["method"] != 8:
            issues.append("compression method %d is not deflate" % i["method"])
        if not i["eof"]:
            issues.append("the stream is truncated; the trailer with CRC and size is missing")
        if i.get("capped"):
            issues.append("stopped after %d MiB: a small archive can expand to a huge size (decompression bombs)" % (CAP >> 20))
        elif i["in"] and i["out"] / i["in"] > 100:
            issues.append("a small archive can expand to a huge size: %d bytes inflate %dx" % (i["in"], i["out"] // i["in"]))
        if i["mtime"] > time.time() + 86400:
            issues.append("modification time %s is in the future" % dt.datetime.fromtimestamp(i["mtime"], dt.timezone.utc).isoformat())
        if issues:
            res += [("WARN", "member %d: %s" % (n, s), n) for s in issues]
        else:
            stamp = "no timestamp stored" if not i["mtime"] else "mtime %s UTC (whole seconds, no time zone)" % dt.datetime.fromtimestamp(i["mtime"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            res.append(("OK", "member %d: deflate, %s, %d bytes out of %d, written on %s" % (n, stamp, i["out"], i["in"], OS.get(i["os"], i["os"])), n))
    if len(infos) > 1 and not any("garbage" in i for i in infos):
        res.append(("OK", "the file holds %d concatenated members; decompressors join them" % len(infos), len(infos)))
    if data[257:262] == b"ustar" or data[257:265] == b"ustar  \x00":
        try:
            res += tar_findings(data, len(infos) + 1)
        except tarfile.TarError:
            res.append(("WARN", "the content looks like tar but cannot be read as one", len(infos) + 1))
    return res


def repack(raw):
    """Recompress with mtime 0; for tar content, sanitise names and drop setuid/setgid."""
    _, data = members(raw)
    if data[257:262] == b"ustar":
        out = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(data)) as src, tarfile.open(fileobj=out, mode="w") as dst:
            for m in src:
                m.name = safe(m.name)
                m.mode &= 0o1777
                if m.name:
                    dst.addfile(m, src.extractfile(m) if m.isfile() else None)
        data = out.getvalue()
    return gzip.compress(data, mtime=0)


def run(argv):
    """Check the inputs named in argv and return an exit code."""
    first, stop, as_json, stdin, apply = None, False, False, False, False
    files, i = [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--first":
            i += 1
            if i >= len(argv) or not argv[i].isdigit() or int(argv[i]) < 1:
                print("wezix: --first needs a positive integer", file=sys.stderr)
                return 2
            first = int(argv[i])
        elif a == "--stop":
            stop = True
        elif a == "--json":
            as_json = True
        elif a == "--apply":
            apply = True
        elif a in ("--from-stdin", "-"):
            stdin = True
        elif a.startswith("--"):
            print("wezix: unknown option " + a, file=sys.stderr)
            return 2
        else:
            files.append(a)
        i += 1
    if not files and not stdin:
        print("usage: wezix FILE", file=sys.stderr)
        return 2
    try:
        raw = sys.stdin.buffer.read() if stdin else open(files[0], "rb").read()
    except OSError:
        print("wezix: cannot read " + files[0], file=sys.stderr)
        return 2
    if raw[:2] != b"\x1f\x8b":
        print("wezix: %s is not a gzip file" % ("stdin" if stdin else files[0]), file=sys.stderr)
        return 2
    found = inspect(raw)
    if first:
        found = [f for f in found if f[2] <= first]
    if stop:
        k = next((j for j, f in enumerate(found) if f[0] != "OK"), None)
        found = found[:k + 1] if k is not None else found
    if as_json:
        print(json.dumps([{"entry": f[2], "level": f[0], "message": f[1]} for f in found], indent=2))
    else:
        for lv, msg, n in found:
            print("[%s] wezix entry=%d %s" % (lv, n, msg))
    if apply:
        data = repack(raw)
        if stdin:
            sys.stdout.buffer.write(data)
        else:
            with open(files[0] + ".fixed", "wb") as f:
                f.write(data)
    return 1 if any(f[0] != "OK" for f in found) else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
