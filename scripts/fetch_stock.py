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
    offset = struct.unpack_from("<I", data, 4)[0]  # header size of file chunk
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


def manifest_info(apk_bytes: bytes) -> tuple[str | None, str | None]:
    """(package, versionName) from an APK's binary manifest, best effort."""
    try:
        with zipfile.ZipFile(io.BytesIO(apk_bytes)) as zf:
            manifest = zf.read("AndroidManifest.xml")
    except Exception:  # noqa: BLE001
        return None, None
    strings = _axml_strings(manifest)
    package = next((s for s in strings
                    if re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+", s)), None)
    # versionName value sits in the pool near the 'versionName' attribute name;
    # fall back to any version-looking string. Exact match is enforced by the
    # caller only when we found a value via the attribute-adjacent heuristic.
    version = None
    if "versionName" in strings:
        idx = strings.index("versionName")
        for cand in strings[idx + 1:idx + 6]:
            if re.match(r"^\d+(\.\d+)+", cand):
                version = cand
                break
    return package, version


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
            has_arm64_split = any("arm64" in n for n in inner_apks)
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
    found_package, found_version = manifest_info(base)
    if found_package and found_package != package:
        raise FetchError(f"{path.name}: package {found_package} != {package}")
    want = clean_app_version(app_version)
    if want != "latest" and found_version and not (
            found_version == want or found_version.startswith(want)):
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


def fetch_uptodown(app: dict, version: str, work: Path) -> Path:
    """Best-effort Uptodown scrape. UNVERIFIED; locale/IP blocks are common."""
    slug = app.get("uptodown_slug")
    if not slug:
        raise FetchError("no uptodown_slug configured")
    base = f"https://{slug}.en.uptodown.com/android"
    _html, links = _scrape_links(f"{base}/download")
    candidates = [l for l in links if "dw.uptodown.com" in l or "/download/" in l]
    if not candidates:
        raise FetchError(f"Uptodown: no download link at {base}/download")
    url = candidates[0]
    if url.startswith("/"):
        url = f"https://{slug}.en.uptodown.com" + url
    return _download(url, work / "stock-uptodown.apkm", ua=BROWSER_UA)


FETCHERS = [("direct", fetch_direct), ("apkeep/APKPure", fetch_apkeep),
            ("APKMirror", fetch_apkmirror), ("Uptodown", fetch_uptodown)]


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
