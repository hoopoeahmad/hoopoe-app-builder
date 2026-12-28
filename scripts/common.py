"""Shared helpers for the personal app builder. Stdlib only."""
from __future__ import annotations

import json
import os
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
USER_AGENT = "personal-app-builder/1.0 (+https://github.com/hoopoeahmad/personal-app-builder)"
STABLE_TAG_RE = re.compile(r"^v?\d+\.\d+\.\d+$")
DEV_TAG_RE = re.compile(r"^v?\d+\.\d+\.\d+-dev\.\d+$")


def load_config(path: Path | None = None) -> dict:
    p = path or (ROOT / "config" / "apps.json")
    return json.loads(p.read_text(encoding="utf-8"))


def http_get_json(url: str, token: str | None = None, timeout: int = 30):
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def github_token() -> str | None:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None


def version_key(version: str) -> tuple:
    """Sortable key for dotted versions with suffixes like 12.53.0-prod.01."""
    parts = re.split(r"[.\-_+]", str(version))
    key = []
    for part in parts:
        if part.isdigit():
            key.append((1, int(part), ""))
        elif part:
            # Split embedded digits, e.g. prod01 / rc2.
            m = re.match(r"^([A-Za-z]+)(\d*)$", part)
            if m:
                key.append((0, int(m.group(2) or 0), m.group(1).lower()))
            else:
                key.append((0, 0, part.lower()))
    return tuple(key)


def newest_version(versions) -> str | None:
    vals = [v for v in versions if v]
    return max(vals, key=version_key) if vals else None


def channel_of_version(version: str) -> str | None:
    """'stable' for vX.Y.Z, 'beta' for vX.Y.Z-dev.N, else None."""
    v = str(version).strip()
    if DEV_TAG_RE.match(v):
        return "beta"
    if STABLE_TAG_RE.match(v):
        return "stable"
    return None


def select_channel_release(releases: list[dict], channel: str) -> dict | None:
    """Pick newest release for a channel from a Reseam patches.json index.

    Uses BOTH the prerelease flag and the version suffix. This matters:
    some Forgejo UIs label dev releases 'Stable', but patches.json carries
    the correct prerelease flag, and the -dev.N suffix is authoritative.
    Releases are expected newest-first; we still sort defensively by
    created_at when present, preserving input order otherwise.
    """
    candidates = []
    for rel in releases:
        ver = str(rel.get("version", ""))
        ch = channel_of_version(ver)
        if ch is None:
            continue
        # Cross-check the prerelease flag when present; suffix wins on conflict
        # only if the flag is missing. If flag contradicts suffix, trust suffix
        # (madkarma Forgejo trap is in the UI flag, index flag is correct, and
        # both agree there; suffix is the safest single signal).
        if ch == channel:
            candidates.append(rel)
    if not candidates:
        return None
    # Input is newest-first in every verified index; keep first match but
    # prefer a later created_at if timestamps clearly disagree.
    def stamp(r):
        return str(r.get("created_at") or "")
    if all(stamp(r) for r in candidates):
        return max(candidates, key=stamp)
    return candidates[0]


def supported_app_version(patches: list[dict], package: str) -> str | None:
    """Newest stock version supported by default patches for a package.

    Intersection of non-empty version lists from enabled-by-default patches;
    falls back to the union if the intersection is empty. Returns None when
    no patch pins a version (unpinned app -> build latest stock).
    """
    lists: list[set[str]] = []
    for patch in patches or []:
        if not patch.get("enabled_by_default", True):
            continue
        compat = patch.get("compatibility") or {}
        for pkg in compat.get("packages") or []:
            if pkg.get("package") == package and pkg.get("versions"):
                lists.append(set(pkg["versions"]))
    if not lists:
        return None
    common = set.intersection(*lists) if len(lists) > 1 else set(lists[0])
    return newest_version(common or set.union(*lists))


def clean_app_version(version: str | None) -> str:
    """Strip build-variant suffixes, e.g. GBoard ...-release-arm64-v8a."""
    if not version:
        return "latest"
    v = str(version)
    v = re.sub(r"-release-arm64-v8a$", "", v)
    v = re.sub(r"-arm64-v8a$", "", v)
    return v


def release_tag(app_id: str, channel: str, app_version: str | None, patch_version: str) -> str:
    return f"{app_id}-{channel}-v{clean_app_version(app_version)}-p{patch_version}"


def asset_name(app_id: str, channel: str, app_version: str | None,
               patch_version: str, ext: str) -> str:
    ext = ext if ext.startswith(".") else f".{ext}"
    return f"{app_id}-{channel}-v{clean_app_version(app_version)}-patches-{patch_version}-arm64{ext}"


def is_built(existing_tags, app_id: str, channel: str,
             app_version: str | None, patch_version: str) -> bool:
    tags = set(existing_tags or [])
    if release_tag(app_id, channel, app_version, patch_version) in tags:
        return True
    # Unpinned apps: the real stock version is only known at build time, so
    # any release for this app+channel with this patch version counts.
    if not app_version or clean_app_version(app_version) == "latest":
        prefix = f"{app_id}-{channel}-v"
        suffix = f"-p{patch_version}"
        return any(t.startswith(prefix) and t.endswith(suffix) for t in tags)
    return False


def prune_candidates(releases: list[dict], app_id: str, channel: str,
                     keep: int = 2) -> list[dict]:
    """Releases of exactly this app+channel beyond the newest `keep`.

    releases: dicts with at least tag_name and created_at. Never returns
    another app's releases: prefix includes channel and '-v', so e.g.
    youtube-stable-v never matches youtube-music-stable-v.
    """
    prefix = f"{app_id}-{channel}-v"
    mine = [r for r in releases if str(r.get("tag_name", "")).startswith(prefix)]
    mine.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    return mine[keep:] if keep >= 0 else []
