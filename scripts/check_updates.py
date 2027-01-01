#!/usr/bin/env python3
"""Poll patch sources, compare with existing GitHub Releases, emit build matrix.

State = existing release tags in this repo (no state file committed back).
Read-only metadata GETs only; never downloads bundles or APKs.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    channel_of_version, clean_app_version, github_token, http_get_json,
    is_built, load_config, release_tag, select_channel_release,
    supported_app_version,
)

FORGEJO = "https://git.reseam.app"


def fetch_reseam_index(source: dict) -> dict:
    """Return a patches.json index dict for a Reseam source."""
    if source["type"] == "reseam-index":
        return http_get_json(source["index_url"])
    if source["type"] == "forgejo-reseam":
        repo = source["repo"]
        releases = http_get_json(f"{FORGEJO}/api/v1/repos/{repo}/releases?limit=20")
        if not releases:
            raise RuntimeError(f"no releases found for {repo}")
        # Newest release's patches.json contains the full history (verified
        # for madkarma and cossale). Never trust Forgejo's prerelease flag:
        # madkarma dev releases are labelled Stable there.
        for rel in releases:
            for asset in rel.get("assets") or []:
                if asset.get("name") == "patches.json":
                    url = asset.get("browser_download_url") or (
                        f"{FORGEJO}/{repo}/releases/download/{rel['tag_name']}/patches.json")
                    return http_get_json(url)
        raise RuntimeError(f"no patches.json asset in recent releases of {repo}")
    raise ValueError(f"not a reseam source: {source['type']}")


def reseam_entries(source_id: str, source: dict, apps: list[dict]) -> list[dict]:
    index = fetch_reseam_index(source)
    bundle = index.get("bundle") or {}
    expected_key = source.get("trust_key")
    actual_key = bundle.get("public_key")
    if expected_key and actual_key != expected_key:
        raise RuntimeError(
            f"trust key mismatch for {source_id}: index says {actual_key!r}, "
            f"config pins {expected_key!r}. Refusing to build.")
    entries = []
    for app in apps:
        for channel in app["channels"]:
            rel = select_channel_release(index.get("releases") or [], channel)
            if rel is None:
                print(f"WARN {app['id']}/{channel}: no {channel} release in {source_id}",
                      file=sys.stderr)
                continue
            app_version = supported_app_version(rel.get("patches") or [], app["package"])
            applied = [
                {"name": patch.get("name") or patch.get("id", ""),
                 "description": patch.get("description") or ""}
                for patch in rel.get("patches") or []
                if patch.get("enabled_by_default") and not patch.get("hidden")
                and any(pk.get("package") == app["package"]
                        for pk in (patch.get("compatibility") or {}).get("packages") or [])
            ]
            entries.append({
                "app_id": app["id"], "app_name": app["name"],
                "package": app["package"], "channel": channel,
                "engine": "reseam", "source_id": source_id,
                "patch_version": str(rel["version"]),
                "app_version": clean_app_version(app_version),
                "bundle_url": rel.get("download_url"),
                "trust_key": expected_key,
                "cli_version": source.get("cli_version"),
                "changelog": (rel.get("description") or "")[:6000],
                "applied_patches": applied,
                "patch_date": rel.get("created_at") or "",
                "notes": app.get("notes", ""),
            })
    return entries


def gboard_entries(source_id: str, source: dict, apps: list[dict]) -> list[dict]:
    repo = source["repo"]
    releases = http_get_json(
        f"https://api.github.com/repos/{repo}/releases?per_page=30",
        token=github_token())
    entries = []
    for app in apps:
        for channel in app["channels"]:
            chosen = None
            for rel in releases:
                if rel.get("draft"):
                    continue
                if channel_of_version(rel.get("tag_name", "")) == channel:
                    chosen = rel
                    break
            if chosen is None:
                print(f"WARN {app['id']}/{channel}: no {channel} release in {repo}",
                      file=sys.stderr)
                continue
            tag = chosen["tag_name"]
            patch_version = tag.lstrip("v")
            bundle_url = next(
                (a["browser_download_url"] for a in chosen.get("assets") or []
                 if a.get("name", "").endswith(".mpp")), None)
            # Supported stock version from patches-list.json at that tag
            # (verified for stable and dev tags).
            app_version = None
            applied = []
            try:
                plist = http_get_json(
                    f"https://raw.githubusercontent.com/{repo}/{tag}/patches-list.json")
                versions = set()
                for patch in plist.get("patches") or []:
                    if patch.get("use", True):
                        pkgs = patch.get("compatiblePackages") or {}
                        versions.update(pkgs.get(app["package"]) or [])
                        if app["package"] in pkgs:
                            applied.append({
                                "name": patch.get("name") or "",
                                "description": patch.get("description") or ""})
                from common import newest_version
                app_version = newest_version(versions)
            except Exception as exc:  # noqa: BLE001
                print(f"WARN patches-list.json for {tag}: {exc}", file=sys.stderr)
            # Extra Morphe bundles applied together (e.g. Rambler
            # Enhancements on GBoard). Their version joins patch_version
            # so a release of either bundle triggers a rebuild.
            extra_bundles, changelog = [], (chosen.get("body") or "")
            for extra in app.get("extra_bundles") or []:
                try:
                    meta = http_get_json(
                        f"https://raw.githubusercontent.com/{extra['repo']}"
                        "/main/patches-bundle.json")
                    plist = http_get_json(
                        f"https://raw.githubusercontent.com/{extra['repo']}"
                        "/main/patches-list.json")
                    extra_applied = [{
                        "name": f"{extra['name']}: {p.get('name') or ''}",
                        "description": p.get("description") or ""}
                        for p in plist.get("patches") or []
                        if p.get("use", True)
                        and app["package"] in (p.get("compatiblePackages") or {})]
                    extra_bundles.append({
                        "name": extra["name"], "version": meta["version"],
                        "bundle_url": meta["download_url"]})
                    applied.extend(extra_applied)
                    patch_version = f"{patch_version}+rambler{meta['version']}"
                    changelog += (f"\n\n**{extra['name']} {meta['version']}**\n"
                                  f"{meta.get('description') or ''}")
                except Exception as exc:  # noqa: BLE001
                    print(f"WARN extra bundle {extra['repo']}: {exc}",
                          file=sys.stderr)
                    raise
            entries.append({
                "app_id": app["id"], "app_name": app["name"],
                "package": app["package"], "channel": channel,
                "engine": "morphe", "source_id": source_id,
                "patch_version": patch_version,
                "app_version": clean_app_version(app_version),
                "bundle_url": bundle_url,
                "extra_bundles": extra_bundles,
                "trust_key": None, "cli_version": None,
                "changelog": changelog[:6000],
                "applied_patches": applied,
                "patch_date": chosen.get("published_at") or "",
                "notes": app.get("notes", ""),
            })
    return entries


def existing_release_tags(repo: str | None) -> list[str]:
    if not repo:
        return []
    tags, page = [], 1
    while page <= 10:
        data = http_get_json(
            f"https://api.github.com/repos/{repo}/releases?per_page=100&page={page}",
            token=github_token())
        if not data:
            break
        tags.extend(r["tag_name"] for r in data if r.get("tag_name"))
        page += 1
    return tags


def collect(config: dict) -> list[dict]:
    entries: list[dict] = []
    for source_id, source in config["sources"].items():
        apps = [a for a in config["apps"] if a["source"] == source_id]
        if not apps:
            continue
        if source["engine"] == "reseam":
            entries.extend(reseam_entries(source_id, source, apps))
        elif source["engine"] == "morphe":
            entries.extend(gboard_entries(source_id, source, apps))
    order = {a["id"]: i for i, a in enumerate(config["apps"])}
    entries.sort(key=lambda e: (order.get(e["app_id"], 99),
                                0 if e["channel"] == "stable" else 1))
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--app", default="all", help="app id or 'all'")
    ap.add_argument("--channel", default="all", choices=["all", "stable", "beta"])
    ap.add_argument("--force", action="store_true",
                    help="build even if the release already exists")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"),
                    help="owner/repo whose releases are the state")
    ap.add_argument("--pretty", action="store_true", help="human table instead of matrix JSON")
    args = ap.parse_args()

    config = load_config()
    entries = collect(config)
    tags = [] if args.force else existing_release_tags(args.repo)

    selected = []
    for e in entries:
        if args.app != "all" and e["app_id"] != args.app:
            continue
        if args.channel != "all" and e["channel"] != args.channel:
            continue
        e["tag"] = release_tag(e["app_id"], e["channel"], e["app_version"], e["patch_version"])
        e["already_built"] = (not args.force) and is_built(
            tags, e["app_id"], e["channel"], e["app_version"], e["patch_version"])
        if not e["already_built"]:
            selected.append(e)

    if args.pretty:
        print(f"{'APP':<16}{'CHANNEL':<9}{'APP VERSION':<26}{'PATCHES':<16}STATE")
        for e in entries:
            if args.app != "all" and e["app_id"] != args.app:
                continue
            if args.channel != "all" and e["channel"] != args.channel:
                continue
            state = "already built" if e.get("already_built") else "TO BUILD"
            print(f"{e['app_name']:<16}{e['channel']:<9}{e['app_version']:<26}"
                  f"{e['patch_version']:<16}{state}")
        print(f"\n{len(selected)} build(s) selected.")
    else:
        matrix = {"include": [{"entry": e} for e in selected]}
        print(json.dumps(matrix))
        out = os.environ.get("GITHUB_OUTPUT")
        if out:
            with open(out, "a", encoding="utf-8") as fh:
                fh.write(f"matrix={json.dumps(matrix)}\n")
                fh.write(f"count={len(selected)}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
