#!/usr/bin/env python3
"""Fetch the exact stock APK/APKM for an app, arm64-v8a, and validate it.

Chain (first success wins, validation failure falls through):
  1. direct URL from config/env (STOCK_URL_<APP_ID> or apps.json direct_url)
  2. apkeep -> APKPure, exact version
  3. APKMirror HTML scrape (best effort; Cloudflare may block runner IPs)
  4. Uptodown HTML scrape (best effort)

Validation: zip content detection (bundles are often served as .apk),
package + versionName from binary AndroidManifest.xml, classes*.dex present,
arm64 split or lib/arm64-v8a present. A base-only or wrong-arch file is
rejected, never patched.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import struct
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import USER_AGENT, clean_app_version, load_config  # noqa: E402

APKEEP_URL = ("https://github.com/EFForg/apkeep/releases/download/1.1.0/"
              "apkeep-x86_64-unknown-linux-gnu")
BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


class FetchError(RuntimeError):
    pass


# ---------------------------------------------------------------- validation
def _axml_strings(data: bytes) -> list[str]:
    """Extract the string pool from a binary AndroidManifest.xml."""
    strings: list[str] = []
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        return strings
    offset = struct.unpack_from("<H", data, 2)[0]  # AXML header size (8)
    while offset + 8 <= len(data):
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8:
            break
        if chunk_type == 0x0001:  # string pool
            count, _styles, flags, strings_start = struct.unpack_from(
                "<IIII", data, offset + 8)
            utf8 = bool(flags & 0x100)
            offsets = [struct.unpack_from("<I", data, offset + header_size + 4 * i)[0]
                       for i in range(count)]
            base = offset + strings_start
            for off in offsets:
                pos = base + off
                try:
                    if utf8:
                        # two length fields (chars, bytes), each 1-2 bytes
                        for _ in range(2):
                            first = data[pos]
                            pos += 2 if first & 0x80 else 1
                        end = data.index(b"\x00", pos)
                        strings.append(data[pos:end].decode("utf-8", "replace"))
                    else:
                        length = struct.unpack_from("<H", data, pos)[0]
                        pos += 2
                        if length & 0x8000:
                            length = ((length & 0x7FFF) << 16) | struct.unpack_from(
                                "<H", data, pos)[0]
                            pos += 2
                        strings.append(
                            data[pos:pos + length * 2].decode("utf-16-le", "replace"))
                except Exception:  # noqa: BLE001 - malformed pool entry, skip
                    continue
            break
        offset += chunk_size
    return strings


def _manifest_attrs(data: bytes) -> dict:
    """Parse binary AndroidManifest.xml properly: string pool + the
    <manifest> element's attributes (package, versionName, ...)."""
    strings: list[str] = []
    offset = struct.unpack_from("<H", data, 2)[0] if len(data) >= 8 else 8
    while offset + 8 <= len(data):
        ctype, hsize, csize = struct.unpack_from("<HHI", data, offset)
        if csize < 8:
            break
        if ctype == 0x0001:  # string pool
            count, _styles, flags, sstart = struct.unpack_from(
                "<IIII", data, offset + 8)
            utf8 = bool(flags & 0x100)
            offs = [struct.unpack_from("<I", data, offset + hsize + 4 * i)[0]
                    for i in range(count)]
            base = offset + sstart
            for off in offs:
                pos = base + off
                try:
                    if utf8:
                        for _ in range(2):
                            pos += 2 if data[pos] & 0x80 else 1
                        end = data.index(b"\x00", pos)
                        strings.append(data[pos:end].decode("utf-8", "replace"))
                    else:
                        ln = struct.unpack_from("<H", data, pos)[0]
                        pos += 2
                        if ln & 0x8000:
                            ln = ((ln & 0x7FFF) << 16) | struct.unpack_from(
                                "<H", data, pos)[0]
                            pos += 2
                        strings.append(
                            data[pos:pos + ln * 2].decode("utf-16-le", "replace"))
                except Exception:  # noqa: BLE001
                    strings.append("")
        elif ctype == 0x0102:  # start element
            _ns, name, astart, asize, acount = struct.unpack_from(
                "<IIHHH", data, offset + 16)
            if name < len(strings) and strings[name] == "manifest":
                attrs = {}
                for i in range(acount):
                    aoff = offset + 16 + astart + i * asize
                    _ans, aname, raw = struct.unpack_from("<III", data, aoff)
                    _tsize, _res0, dtype, dval = struct.unpack_from(
                        "<HBBI", data, aoff + 12)
                    key = strings[aname] if aname < len(strings) else str(aname)
                    if raw != 0xFFFFFFFF and raw < len(strings):
                        attrs[key] = strings[raw]
                    elif dtype == 0x03 and dval < len(strings):
                        attrs[key] = strings[dval]
                    else:
                        attrs[key] = dval
                return attrs
        offset += csize
    return {}


def manifest_info(apk_bytes: bytes, expected_package: str | None = None) -> tuple[str | None, str | None]:
    """(package, versionName) from an APK's binary manifest, exact parse."""
    try:
        with zipfile.ZipFile(io.BytesIO(apk_bytes)) as zf:
            manifest = zf.read("AndroidManifest.xml")
    except Exception:  # noqa: BLE001
        return None, None
    attrs = _manifest_attrs(manifest)
    package = attrs.get("package")
    version = attrs.get("versionName")
    return (package if isinstance(package, str) else None,
            version if isinstance(version, str) else None)


def validate_stock(path: Path, package: str, app_version: str) -> dict:
    """Raise FetchError unless path is the right app/version with arm64 code."""
    data = path.read_bytes()
    if not zipfile.is_zipfile(io.BytesIO(data)):
        raise FetchError(f"{path.name}: not a zip/APK")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
        inner_apks = [n for n in names if n.lower().endswith(".apk")]
        if inner_apks:
            # Split bundle (.apkm/.xapk/.apks), whatever the extension says.
            # Base = inner APK containing classes*.dex (config splits don't).
            # Prefer base.apk/base-master.apk, else largest dex-bearing APK.
            ordered = sorted(inner_apks,
                             key=lambda n: zf.getinfo(n).file_size, reverse=True)
            ordered.sort(key=lambda n: Path(n).name not in
                         ("base.apk", "base-master.apk"))
            base = None
            for cand in ordered:
                data_c = zf.read(cand)
                try:
                    with zipfile.ZipFile(io.BytesIO(data_c)) as cz:
                        if any(re.fullmatch(r"classes\d*\.dex", x)
                               for x in cz.namelist()):
                            base = data_c
                            break
                except Exception:
                    continue
            if base is None:
                raise FetchError(f"{path.name}: no inner APK with classes*.dex")
            has_arm64_split = any("arm64-v8a" in n or "arm64_v8a" in n for n in inner_apks)
            kind = "bundle"
        else:
            base, has_arm64_split, kind = data, False, "single"
    with zipfile.ZipFile(io.BytesIO(base)) as zf:
        base_names = zf.namelist()
    if not any(re.fullmatch(r"classes\d*\.dex", n) for n in base_names):
        raise FetchError(f"{path.name}: no classes*.dex (config-only APK?)")
    has_arm64_libs = any(n.startswith("lib/arm64-v8a/") for n in base_names)
    # Some apps ship no native code at all; then arch is irrelevant.
    has_any_libs = any(n.startswith("lib/") for n in base_names)
    if has_any_libs and not (has_arm64_split or has_arm64_libs):
        raise FetchError(f"{path.name}: native libs present but no arm64-v8a")
    found_package, found_version = manifest_info(base, package)
    if found_package != package:
        raise FetchError(f"{path.name}: package {found_package!r} != {package}")
    want = clean_app_version(app_version)
    if want != "latest":
        if not found_version:
            raise FetchError(f"{path.name}: could not read versionName; "
                             f"refusing unverified stock (want {want})")
        if not (found_version == want
                or clean_app_version(found_version) == want
                or found_version.startswith(want + "-")):
            raise FetchError(f"{path.name}: version {found_version} != {want}")
    return {"kind": kind, "package": found_package or package,
            "version": found_version or want,
            "arm64": bool(has_arm64_split or has_arm64_libs or not has_any_libs)}


# ------------------------------------------------------------------ fetchers
def _download(url: str, dest: Path, ua: str = USER_AGENT, timeout: int = 300) -> Path:
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as fh:
        while chunk := resp.read(1024 * 256):
            fh.write(chunk)
    if dest.stat().st_size < 100_000:
        raise FetchError(f"{url}: suspiciously small download")
    return dest


def fetch_direct(app: dict, version: str, work: Path) -> Path:
    env_key = "STOCK_URL_" + app["id"].upper().replace("-", "_")
    url = os.environ.get(env_key) or app.get("direct_url")
    if not url:
        raise FetchError("no direct URL configured")
    return _download(url.format(version=version, package=app["package"]),
                     work / "stock-direct.apkm")


def fetch_apkeep(app: dict, version: str, work: Path) -> Path:
    apkeep = work / "apkeep"
    if not apkeep.exists():
        _download(APKEEP_URL, apkeep)
        apkeep.chmod(0o755)
    out = work / "apkeep-out"
    out.mkdir(exist_ok=True)
    spec = app["package"] if clean_app_version(version) == "latest" \
        else f"{app['package']}@{clean_app_version(version)}"
    proc = subprocess.run(
        [str(apkeep), "-a", spec, "-d", "apk-pure", "-o",
         "acknowledge_dangers=true,arch=arm64-v8a", str(out)],
        capture_output=True, text=True, timeout=600)
    files = [p for p in out.rglob("*") if p.is_file()]
    if proc.returncode != 0 or not files:
        raise FetchError(f"apkeep failed: {(proc.stderr or proc.stdout)[-500:]}")
    return max(files, key=lambda p: p.stat().st_size)


def _scrape_links(url: str) -> tuple[str, list[str]]:
    req = urllib.request.Request(url, headers={"User-Agent": BROWSER_UA})
    with urllib.request.urlopen(req, timeout=60) as resp:
        html = resp.read().decode("utf-8", "replace")
    links = re.findall(r'href="([^"]+)"', html)
    return html, links


def fetch_apkmirror(app: dict, version: str, work: Path) -> Path:
    """Best-effort APKMirror scrape. UNVERIFIED against live Cloudflare."""
    slug = app.get("apkmirror_slug")
    if not slug:
        raise FetchError("no apkmirror_slug configured")
    ver = clean_app_version(version)
    app_slug = slug.split("/")[-1]
    release = (f"https://www.apkmirror.com/apk/{slug}/"
               f"{app_slug}-{ver.replace('.', '-')}-release/")
    _html, links = _scrape_links(release)
    variant_links = [l for l in links if "download" in l and "key=" in l]
    # Prefer arm64 bundle variants when the href advertises them.
    variant_links.sort(key=lambda l: (0 if "arm64" in l else 1,
                                      0 if "bundle" in l else 1))
    if not variant_links:
        raise FetchError(f"APKMirror: no variant download links at {release}")
    page = variant_links[0]
    if page.startswith("/"):
        page = "https://www.apkmirror.com" + page
    _html, links = _scrape_links(page)
    direct = [l for l in links if "/wp-content/themes/APKMirror/download.php" in l]
    if not direct:
        raise FetchError("APKMirror: no final download.php link (blocked?)")
    url = direct[0] if direct[0].startswith("http") else "https://www.apkmirror.com" + direct[0]
    return _download(url, work / "stock-apkmirror.apkm", ua=BROWSER_UA)


UPTODOWN_API = "https://www.uptodown.app"
UPTODOWN_UA = ("Dalvik/2.1.0 (Linux; U; Android 16; "
               "Pixel 8 Pro Build/BP4A.260205.001)")
# Anonymous client credentials shipped in the Uptodown Android app
# (same flow Obtainium uses); overridable if Uptodown rotates them.
UPTODOWN_HMAC_KEY = os.environ.get(
    "UPTODOWN_API_HMAC_KEY", "MDGMXUMdvHJBG/vjdFgmqX6LUdy7ecfwvYNd0gyfOCs=")
UPTODOWN_CLIENT_VERSION = os.environ.get("UPTODOWN_API_CLIENT_VERSION", "739")


def _uptodown_token() -> str:
    import hashlib
    import hmac as hmac_mod
    import secrets
    import time
    import urllib.parse
    identifier = secrets.token_hex(8)
    timestamp = str(int(time.time()))
    signature = hmac_mod.new(UPTODOWN_HMAC_KEY.encode(), timestamp.encode(),
                             hashlib.sha256).hexdigest()
    form = urllib.parse.urlencode({
        "identifier": identifier, "id_plataforma": "13", "lang": "en",
        "unixtime": timestamp, "hmac": signature}).encode()
    req = urllib.request.Request(
        f"{UPTODOWN_API}/eapi/auth/token?identifier={identifier}", data=form,
        headers={"User-Agent": UPTODOWN_UA, "Identificador": "Uptodown_Android",
                 "Identificador-Version": UPTODOWN_CLIENT_VERSION,
                 "Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        token = json.load(resp).get("token")
    if not token:
        raise FetchError("Uptodown API auth returned no token")
    return token


def _uptodown_download_url(app_code: str, file_id: str) -> str:
    for attempt in range(2):
        token = _uptodown_token()
        req = urllib.request.Request(
            f"{UPTODOWN_API}/eapi/apps/{app_code}/file/{file_id}/downloadUrl",
            headers={"User-Agent": UPTODOWN_UA,
                     "Identificador": "Uptodown_Android",
                     "Identificador-Version": UPTODOWN_CLIENT_VERSION,
                     "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 401 and attempt == 0:
                continue
            raise FetchError(f"Uptodown API downloadUrl HTTP {exc.code}")
        url = (body.get("data") or {}).get("downloadURL")
        if body.get("success") == 1 and url:
            return url
        raise FetchError(f"Uptodown API downloadUrl failed: {str(body)[:200]}")
    raise FetchError("Uptodown API downloadUrl unauthorized after retry")


def fetch_uptodown(app: dict, version: str, work: Path) -> Path:
    """Uptodown catalog HTML for version/file-id discovery, then the mobile
    API for the signed download URL (website download is Turnstile-gated)."""
    slug = app.get("uptodown_slug")
    if not slug:
        raise FetchError("no uptodown_slug configured")
    base = f"https://{slug}.en.uptodown.com/android"
    html, _links = _scrape_links(f"{base}/versions")
    code_match = re.search(r'data-code="(\d+)"', html)
    if not code_match:
        raise FetchError(f"Uptodown: no app code at {base}/versions")
    app_code = code_match.group(1)
    entries = [{"file_id": m.group(1), "kind": m.group(2),
                "version": m.group(3)}
               for m in re.finditer(
                   r'data-version-id="(\d+)"[^>]*>\s*'
                   r'<span class="type (\w+)"[^>]*>[^<]*</span>\s*'
                   r'<span class="version">([^<]+)</span>', html)]
    want = clean_app_version(version)

    def pick(pool):
        matches = [e for e in pool
                   if want == "latest" or e["version"] == want
                   or e["version"].startswith(want + "-")
                   or clean_app_version(e["version"]) == want]
        # Prefer arm64 variant, then xapk bundle.
        matches.sort(key=lambda e: (0 if "arm64" in e["version"] else 1,
                                    0 if e["kind"] == "xapk" else 1))
        return matches[0] if matches else None

    chosen = pick(entries)
    page = 2
    while chosen is None and page <= 20:
        req = urllib.request.Request(
            f"{base}/apps/{app_code}/versions/{page}",
            headers={"User-Agent": BROWSER_UA})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.load(resp).get("data") or []
        if not data:
            break
        chosen = pick([{"file_id": str(d["fileID"]),
                        "kind": d.get("kindFile", ""),
                        "version": d.get("version", "")} for d in data])
        page += 1
    if chosen is None:
        raise FetchError(f"Uptodown: version {want} not in catalog for {slug}")
    print(f"[fetch] Uptodown {slug} {chosen['version']} "
          f"({chosen['kind']}, file {chosen['file_id']})")
    url = _uptodown_download_url(app_code, chosen["file_id"])
    return _download(url, work / "stock-uptodown.apkm", ua=UPTODOWN_UA)


FETCHERS = [("direct", fetch_direct), ("apkeep/APKPure", fetch_apkeep),
            ("Uptodown", fetch_uptodown), ("APKMirror", fetch_apkmirror)]


def fetch_stock(app: dict, version: str, work: Path) -> tuple[Path, dict]:
    work.mkdir(parents=True, exist_ok=True)
    errors = []
    for name, fn in FETCHERS:
        try:
            print(f"[fetch] trying {name} for {app['id']} {version} ...")
            path = fn(app, version, work)
            info = validate_stock(path, app["package"], version)
            print(f"[fetch] OK via {name}: {path.name} {info}")
            return path, info
        except Exception as exc:  # noqa: BLE001 - fall through to next source
            errors.append(f"{name}: {exc}")
            print(f"[fetch] {name} failed: {exc}", file=sys.stderr)
    raise FetchError("all stock sources failed for "
                     f"{app['id']} {version}:\n  " + "\n  ".join(errors))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--app", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--work", default="work")
    args = ap.parse_args()
    config = load_config()
    app = next(a for a in config["apps"] if a["id"] == args.app)
    path, info = fetch_stock(app, args.version, Path(args.work))
    print(json.dumps({"path": str(path), **info}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
