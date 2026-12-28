#!/usr/bin/env python3
"""Build one app+channel entry from the checker matrix.

Downloads the patch bundle + CLI, fetches stock, patches with default
patches only, signs with secrets from env, writes build-result.json.
Secrets are decoded to a temp dir outside the workspace and shredded after.
Never prints secret values.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    USER_AGENT, asset_name, clean_app_version, github_token, http_get_json,
    load_config, release_tag,
)
from fetch_stock import fetch_stock  # noqa: E402

RESEAM_CLI_URL = "https://cdn.reseam.app/engine/v{version}/reseam-linux-x64"


def download(url: str, dest: Path) -> Path:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh, length=1024 * 256)
    return dest


def shred(path: Path) -> None:
    try:
        if path.is_file():
            size = path.stat().st_size
            with open(path, "r+b") as fh:
                fh.write(b"\x00" * size)
            path.unlink()
    except OSError:
        pass


def decode_secret(env_name: str, dest: Path) -> Path:
    raw = os.environ.get(env_name)
    if not raw:
        raise RuntimeError(
            f"missing secret {env_name}. Add it in GitHub repo "
            "Settings > Secrets and variables > Actions (see SETUP.md).")
    data = base64.b64decode(raw)
    # Some Android keystore exports append trailing bytes after the PKCS#12
    # DER SEQUENCE; strict parsers (reseam CLI) reject that. Truncate to the
    # DER-declared length.
    if len(data) > 4 and data[0] == 0x30:
        lb = data[1]
        if lb & 0x80:
            n = lb & 0x7F
            total = 2 + n + int.from_bytes(data[2:2 + n], "big")
        else:
            total = 2 + lb
        if 0 < total < len(data):
            print(f"note: trimmed {len(data) - total} trailing keystore bytes")
            data = data[:total]
    dest.write_bytes(data)
    dest.chmod(0o600)
    return dest


def require_env(name: str) -> str:
    val = os.environ.get(name)
    if not val:
        raise RuntimeError(f"missing secret {name} (see SETUP.md)")
    return val


def run(cmd: list[str], env: dict | None = None) -> None:
    print("+", " ".join(cmd[:2]), "...")  # never echo full args (may hold paths/secrets)
    proc = subprocess.run(cmd, env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    tail = "\n".join((proc.stdout or "").splitlines()[-40:])
    if tail:
        print(tail)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd[0]}")


def normalize_pkcs12(path: Path, password_env: str) -> Path:
    """Re-export a PKCS#12 via openssl to drop nonstandard trailing data
    some Android keystore exports contain (strict parsers reject it).
    Same key/cert/password; only the container encoding is normalized."""
    pem = path.with_suffix(".pem")
    out = path.with_name(path.stem + "-normalized.p12")
    env = dict(os.environ)
    try:
        subprocess.run(
            ["openssl", "pkcs12", "-in", str(path),
             "-passin", f"env:{password_env}", "-nodes", "-out", str(pem)],
            check=True, capture_output=True, text=True, env=env)
        subprocess.run(
            ["openssl", "pkcs12", "-export", "-inkey", str(pem),
             "-in", str(pem), "-name", "hoopoe",
             "-passout", f"env:{password_env}", "-out", str(out)],
            check=True, capture_output=True, text=True, env=env)
        print("keystore normalized via openssl re-export")
        return out
    except Exception as exc:  # keep original if openssl unavailable/fails
        print(f"WARN: keystore normalize failed ({exc}); using original")
        return path
    finally:
        shred(pem)


def build_reseam(entry: dict, stock: Path, work: Path, secret_dir: Path) -> Path:
    bundle = download(entry["bundle_url"], work / "patches.reseam")
    cli_version = entry.get("cli_version") or "1.7.1"
    cli = download(RESEAM_CLI_URL.format(version=cli_version), work / "reseam")
    cli.chmod(0o755)
    keystore = normalize_pkcs12(
        decode_secret("RESEAM_KEYSTORE_BASE64", secret_dir / "reseam.p12"),
        "RESEAM_KEYSTORE_PASSWORD")
    out = work / asset_name(entry["app_id"], entry["channel"], entry["app_version"],
                            entry["patch_version"], ".apks")
    env = dict(os.environ)
    env["RESEAM_KEYSTORE_PASSWORD"] = require_env("RESEAM_KEYSTORE_PASSWORD")
    run([str(cli), "patch", str(stock),
         "--bundle", str(bundle),
         "--trust", entry["trust_key"],
         "--preset", "recommended",       # default patches only
         "--abi", "arm64-v8a",
         "--keystore", str(keystore),
         "--output", str(out)], env=env)
    return out


def resolve_morphe_desktop(channel: str, work: Path) -> Path:
    releases = http_get_json(
        "https://api.github.com/repos/MorpheApp/morphe-desktop/releases?per_page=20",
        token=github_token())
    want_pre = channel == "beta"
    for rel in releases:
        if rel.get("draft") or bool(rel.get("prerelease")) != want_pre:
            continue
        for asset in rel.get("assets") or []:
            if asset["name"].endswith("-all.jar"):
                print(f"morphe-desktop {rel['tag_name']} ({channel})")
                return download(asset["browser_download_url"], work / asset["name"])
    raise RuntimeError(f"no morphe-desktop {channel} release with -all.jar found")


def build_morphe(entry: dict, stock: Path, work: Path, secret_dir: Path) -> Path:
    bundle = download(entry["bundle_url"], work / "patches.mpp")
    jar = resolve_morphe_desktop(entry["channel"], work)
    keystore = decode_secret("MORPHE_KEYSTORE_BASE64", secret_dir / "morphe.p12")
    out = work / asset_name(entry["app_id"], entry["channel"], entry["app_version"],
                            entry["patch_version"], ".apk")
    # No patch-selection flags = bundle default patches only.
    run(["java", "-jar", str(jar), "patch",
         "-p", str(bundle),
         "-o", str(out),
         "--striplibs", "arm64-v8a",
         "--keystore", str(keystore),
         "--keystore-password", require_env("MORPHE_KEYSTORE_PASSWORD"),
         "--keystore-entry-alias", require_env("MORPHE_KEY_ALIAS"),
         "--keystore-entry-password", require_env("MORPHE_KEYSTORE_PASSWORD"),
         str(stock)])
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--entry-json", default=os.environ.get("ENTRY_JSON", ""))
    ap.add_argument("--work", default="work")
    args = ap.parse_args()
    if not args.entry_json:
        print("ERROR: --entry-json / ENTRY_JSON required", file=sys.stderr)
        return 2
    entry = json.loads(args.entry_json)
    config = load_config()
    app = next(a for a in config["apps"] if a["id"] == entry["app_id"])
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)

    secret_dir = Path(tempfile.mkdtemp(prefix="builder-secrets-"))
    try:
        stock, info = fetch_stock(app, entry["app_version"], work / "stock")
        # For unpinned apps, adopt the real stock version we fetched.
        if clean_app_version(entry["app_version"]) == "latest" and info.get("version"):
            entry["app_version"] = clean_app_version(info["version"])
        if entry["engine"] == "reseam":
            out = build_reseam(entry, stock, work, secret_dir)
        else:
            out = build_morphe(entry, stock, work, secret_dir)
    finally:
        for p in secret_dir.iterdir():
            shred(p)
        secret_dir.rmdir()

    if not out.is_file() or out.stat().st_size < 100_000:
        print(f"ERROR: patched output missing/small: {out}", file=sys.stderr)
        return 1
    sha = hashlib.sha256(out.read_bytes()).hexdigest()
    result = {
        **{k: entry[k] for k in ("app_id", "app_name", "package", "channel",
                                 "engine", "patch_version", "app_version",
                                 "changelog", "notes")},
        "tag": release_tag(entry["app_id"], entry["channel"],
                           entry["app_version"], entry["patch_version"]),
        "asset_path": str(out), "asset_name": out.name,
        "size_bytes": out.stat().st_size, "sha256": sha,
    }
    (work / "build-result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps({k: result[k] for k in
                      ("tag", "asset_name", "size_bytes", "sha256")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
