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
# "Recommended" CLI = latest stable Reseam/reseam release (the formula
# FiorenMas and nullcpy use; Reseam publishes no recommended-version field).
# A new CLI must pass a smoke test against the actual bundle before use;
# on any failure we fall back to this last known-good pinned version.
RESEAM_CLI_FALLBACK_VERSION = "1.7.1"
RESEAM_CLI_SHA256 = {"1.7.1": "a90a326ffbda242ebe8dbb3be6262c113641a70bf14a64072158850bb61fe62c"}
# Expected signing-cert fingerprints. A different keystore in secrets must
# FAIL the build, never silently sign with a new key (breaks app updates).
EXPECTED_CERT_SHA256 = {
    "reseam": "5f1c1a986e4da9f307d71e0f948dfe8888e0c83c646aef86c7d33b516f6dae6c",
    "morphe": "413fa11134e91d9d6ef0d8224b268a77c1a576ccd9eddb0d6a64bf504ac6ea5f",
}


def verify_keystore_fingerprint(path: Path, password_env: str, engine: str) -> None:
    """Extract cert from PKCS#12 via openssl and compare fingerprint."""
    env = dict(os.environ)
    proc = subprocess.run(
        ["openssl", "pkcs12", "-in", str(path), "-passin", f"env:{password_env}",
         "-nokeys", "-clcerts"], capture_output=True, env=env)
    if proc.returncode != 0:
        # legacy algorithms fallback
        proc = subprocess.run(
            ["openssl", "pkcs12", "-legacy", "-in", str(path),
             "-passin", f"env:{password_env}", "-nokeys", "-clcerts"],
            capture_output=True, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"{engine} keystore unreadable (wrong password or "
                           "corrupted secret); refusing to build")
    cert = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
                          input=proc.stdout, capture_output=True)
    got = cert.stdout.decode().strip().split("=")[-1].replace(":", "").lower()
    want = EXPECTED_CERT_SHA256[engine]
    if got != want:
        raise RuntimeError(
            f"{engine} signing cert fingerprint mismatch: got {got}, "
            f"expected {want}. Refusing to sign with an unexpected key.")
    print(f"{engine} signing cert fingerprint verified", flush=True)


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
    dest.write_bytes(base64.b64decode(raw))
    dest.chmod(0o600)
    return dest


def require_env(name: str) -> str:
    val = os.environ.get(name)
    if not val:
        raise RuntimeError(f"missing secret {name} (see SETUP.md)")
    return val


def run(cmd: list[str], env: dict | None = None) -> str:
    print("+", " ".join(cmd[:2]), "...")  # never echo full args (may hold paths/secrets)
    proc = subprocess.run(cmd, env=env, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    tail = "\n".join((proc.stdout or "").splitlines()[-40:])
    if tail:
        print(tail)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd[0]}")
    return proc.stdout or ""


def normalize_pkcs12(path: Path, password_env: str, strip_mac: bool = True) -> Path:
    """Re-export a PKCS#12 via openssl to drop nonstandard trailing data
    some Android keystore exports contain (strict parsers reject it).
    Same key/cert/password; only the container encoding is normalized."""
    # Reseam CLI's PKCS#12 parser rejects the optional macData element
    # ("trailing data ... 65 bytes remaining"). Strip it: rebuild the outer
    # SEQUENCE with only version + authSafe.
    try:
        if not strip_mac:
            raise ValueError("mac strip skipped")
        data = path.read_bytes()
        def _len(d, i):
            lb = d[i]; i += 1
            if lb & 0x80:
                n = lb & 0x7F
                return int.from_bytes(d[i:i+n], "big"), i + n
            return lb, i
        if data[0] == 0x30:
            outer_len, pos = _len(data, 1)
            elems = []
            while pos < len(data):
                start = pos
                pos += 1
                elen, pos = _len(data, pos)
                pos += elen
                elems.append(data[start:pos])
            if len(elems) == 3:
                body = elems[0] + elems[1]
                if len(body) < 128:
                    hdr = bytes([0x30, len(body)])
                elif len(body) < 256:
                    hdr = bytes([0x30, 0x81, len(body)])
                else:
                    hdr = bytes([0x30, 0x82]) + len(body).to_bytes(2, "big")
                stripped = path.with_name(path.stem + "-nomac.p12")
                stripped.write_bytes(hdr + body)
                print("keystore macData stripped for reseam CLI")
                return stripped
    except Exception as exc:
        print(f"WARN: macData strip failed ({exc})")
    pem = path.with_suffix(".pem")
    out = path.with_name(path.stem + "-normalized.p12")
    env = dict(os.environ)
    # Java's PKCS12 parser (Android/BouncyCastle exports) is more lenient
    # than openssl/reseam; convert through keytool first when available.
    try:
        subprocess.run(
            ["keytool", "-importkeystore",
             "-srckeystore", str(path), "-srcstoretype", "PKCS12",
             "-srcstorepass:env", password_env,
             "-destkeystore", str(out), "-deststoretype", "PKCS12",
             "-deststorepass:env", password_env, "-noprompt"],
            check=True, capture_output=True, text=True, env=env)
        print("keystore normalized via keytool re-export")
        return out
    except Exception as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        print(f"WARN: keytool normalize failed: {detail[-300:]}")
    try:
        try:
            subprocess.run(
                ["openssl", "pkcs12", "-legacy", "-in", str(path),
                 "-passin", f"env:{password_env}", "-nodes", "-out", str(pem)],
                check=True, capture_output=True, text=True, env=env)
        except subprocess.CalledProcessError:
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
    except subprocess.CalledProcessError as exc:
        print("WARN: keystore normalize failed: "
              f"{(exc.stderr or exc.stdout or '')[-400:]}; using original")
        return path
    except Exception as exc:  # keep original if openssl unavailable/fails
        print(f"WARN: keystore normalize failed ({exc}); using original")
        return path
    finally:
        shred(pem)


def _log_applied(entry: dict, log: str) -> None:
    """Cross-check catalog patch list against engine output when names
    appear there; warn loudly (never silently) when they do not."""
    names = [p.get("name", "") for p in entry.get("applied_patches") or []]
    if not names:
        print("WARN: no applied-patch list from catalog", flush=True)
        return
    found = sum(1 for n in names if n and n.lower() in log.lower())
    print(f"[patches] catalog default patches: {len(names)}; "
          f"names seen in engine log: {found}", flush=True)
    if found == 0:
        print("WARN: engine log mentions none of the catalog patches; "
              "applied list is catalog-derived, not engine-verified",
              flush=True)


def _cli_smoke_test(cli: Path, bundle: Path, trust_key: str) -> bool:
    """The exact failure CLI 1.8.0 hit: loading the bundle. A CLI that
    cannot list this bundle must never be used to patch with it."""
    proc = subprocess.run(
        [str(cli), "bundle", "list", str(bundle), "--trust", trust_key,
         "--json"], capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        print(f"WARN: reseam CLI smoke test failed: "
              f"{(proc.stderr or proc.stdout)[-300:]}", flush=True)
    return proc.returncode == 0


def resolve_reseam_cli(bundle: Path, trust_key: str, work: Path) -> Path:
    """Latest stable Reseam CLI (digest-verified, smoke-tested against the
    bundle), falling back to the pinned known-good version."""
    try:
        rel = http_get_json(
            "https://api.github.com/repos/Reseam/reseam/releases/latest",
            token=github_token())
        version = rel["tag_name"].lstrip("v")
        asset = next(a for a in rel["assets"]
                     if a["name"] == "reseam-linux-x64")
        cli = download(asset["browser_download_url"], work / "reseam")
        cli.chmod(0o755)
        digest = asset.get("digest") or ""
        if digest.startswith("sha256:"):
            got = hashlib.sha256(cli.read_bytes()).hexdigest()
            if got != digest[7:]:
                raise RuntimeError("reseam CLI checksum mismatch vs "
                                   "GitHub asset digest; refusing")
        if not _cli_smoke_test(cli, bundle, trust_key):
            raise RuntimeError(f"reseam CLI {version} cannot load this bundle")
        print(f"reseam CLI {version} (latest stable, smoke test passed)")
        return cli
    except Exception as exc:  # noqa: BLE001 - fall back, never break builds
        print(f"WARN: latest reseam CLI unusable ({exc}); falling back to "
              f"pinned {RESEAM_CLI_FALLBACK_VERSION}", flush=True)
    cli = download(RESEAM_CLI_URL.format(
        version=RESEAM_CLI_FALLBACK_VERSION), work / "reseam-fallback")
    cli.chmod(0o755)
    want_sha = RESEAM_CLI_SHA256[RESEAM_CLI_FALLBACK_VERSION]
    got_sha = hashlib.sha256(cli.read_bytes()).hexdigest()
    if got_sha != want_sha:
        raise RuntimeError(f"reseam CLI {RESEAM_CLI_FALLBACK_VERSION} "
                           f"checksum mismatch: {got_sha} != {want_sha}; "
                           "refusing to run it")
    if not _cli_smoke_test(cli, bundle, trust_key):
        raise RuntimeError("pinned reseam CLI also cannot load this bundle")
    print(f"reseam CLI {RESEAM_CLI_FALLBACK_VERSION} (pinned fallback)")
    return cli


def build_reseam(entry: dict, stock: Path, work: Path, secret_dir: Path) -> Path:
    bundle = download(entry["bundle_url"], work / "patches.reseam")
    cli = resolve_reseam_cli(bundle, entry["trust_key"], work)
    raw_keystore = decode_secret("RESEAM_KEYSTORE_BASE64", secret_dir / "reseam.p12")
    verify_keystore_fingerprint(raw_keystore, "RESEAM_KEYSTORE_PASSWORD", "reseam")
    keystore = normalize_pkcs12(raw_keystore, "RESEAM_KEYSTORE_PASSWORD")
    out = work / asset_name(entry["app_id"], entry["channel"], entry["app_version"],
                            entry["patch_version"], ".apks")
    env = dict(os.environ)
    env["RESEAM_KEYSTORE_PASSWORD"] = require_env("RESEAM_KEYSTORE_PASSWORD")
    out_log = run([str(cli), "patch", str(stock),
         "--bundle", str(bundle),
         "--trust", entry["trust_key"],
         "--preset", "recommended",       # default patches only
         "--abi", "arm64-v8a",
         "--keystore", str(keystore),
         "--output", str(out)], env=env)
    _log_applied(entry, out_log)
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
                jar = download(asset["browser_download_url"], work / asset["name"])
                digest = asset.get("digest") or ""
                if digest.startswith("sha256:"):
                    got = hashlib.sha256(jar.read_bytes()).hexdigest()
                    if got != digest[7:]:
                        raise RuntimeError("morphe-desktop checksum mismatch "
                                           "vs GitHub asset digest; refusing")
                    print("morphe-desktop checksum verified vs GitHub digest")
                return jar
    raise RuntimeError(f"no morphe-desktop {channel} release with -all.jar found")


def build_morphe(entry: dict, stock: Path, work: Path, secret_dir: Path) -> Path:
    bundle = download(entry["bundle_url"], work / "patches.mpp")
    extra_bundles = []
    for i, extra in enumerate(entry.get("extra_bundles") or []):
        path = download(extra["bundle_url"], work / f"patches-extra-{i}.mpp")
        print(f"extra bundle: {extra['name']} {extra['version']}")
        extra_bundles.append(path)
    jar = resolve_morphe_desktop(entry["channel"], work)
    keystore = decode_secret("MORPHE_KEYSTORE_BASE64", secret_dir / "morphe.p12")
    verify_keystore_fingerprint(keystore, "MORPHE_KEYSTORE_PASSWORD", "morphe")
    out = work / asset_name(entry["app_id"], entry["channel"], entry["app_version"],
                            entry["patch_version"], ".apk")
    # No patch-selection flags = bundle default patches only.
    patch_args = ["-p", str(bundle)]
    for path in extra_bundles:
        patch_args += ["-p", str(path)]
    out_log = run(["java", "-jar", str(jar), "patch",
         *patch_args,
         "-o", str(out),
         "--striplibs", "arm64-v8a",
         "--keystore", str(keystore),
         "--keystore-password", require_env("MORPHE_KEYSTORE_PASSWORD"),
         "--keystore-entry-alias", require_env("MORPHE_KEY_ALIAS"),
         "--keystore-entry-password", require_env("MORPHE_KEYSTORE_PASSWORD"),
         str(stock)])
    _log_applied(entry, out_log)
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
                                 "changelog", "notes", "applied_patches", "patch_date")},
        "tag": release_tag(entry["app_id"], entry["channel"],
                           entry["app_version"], entry["patch_version"]),
        "asset_path": str(out), "asset_name": out.name,
        "size_bytes": out.stat().st_size, "sha256": sha,
        "built_at": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc).isoformat(),
    }
    (work / "build-result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps({k: result[k] for k in
                      ("tag", "asset_name", "size_bytes", "sha256")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
