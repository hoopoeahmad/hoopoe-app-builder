#!/usr/bin/env python3
"""Publish build-result.json as a GitHub Release, then prune old releases.

Uses the `gh` CLI (preinstalled on GitHub runners) with GH_TOKEN env.
Pruning keeps the newest N releases of THIS app+channel only.
Prints the direct asset download URL to stdout (last line) and to
$GITHUB_OUTPUT as download_url.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import load_config, prune_candidates  # noqa: E402


def gh(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["gh", *args], text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])} failed: {proc.stderr[-800:]}")
    return proc


def release_notes(result: dict) -> str:
    channel = "beta (developer patches)" if result["channel"] == "beta" else "stable"
    lines = [
        f"**{result['app_name']}** — {channel}",
        "",
        f"- App version: `{result['app_version']}`",
        f"- Patches: `{result['patch_version']}` ({result['engine']}, default patches)",
        f"- Architecture: arm64-v8a",
        f"- Size: {result['size_bytes'] / (1024 * 1024):.1f} MB",
        f"- SHA-256: `{result['sha256']}`",
    ]
    if result.get("notes"):
        lines += ["", f"ℹ️ {result['notes']}"]
    if (result.get("changelog") or "").strip():
        lines += ["", "## Patch changes", "", result["changelog"].strip()[:6000]]
    lines += ["", "---",
              "Personal use only. Please do not download or redistribute "
              "builds from this repository."]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--result", default="work/build-result.json")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    args = ap.parse_args()
    result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    config = load_config()
    keep = int(config.get("keep_releases_per_app_channel", 2))
    tag = result["tag"]
    repo_args = ["--repo", args.repo] if args.repo else []

    existing = gh(["release", "view", tag, *repo_args], check=False)
    if existing.returncode == 0:
        print(f"Release {tag} already exists; replacing asset.")
        gh(["release", "upload", tag, result["asset_path"], "--clobber", *repo_args])
    else:
        notes_file = Path(args.result).with_name("release-notes.md")
        notes_file.write_text(release_notes(result), encoding="utf-8")
        cmd = ["release", "create", tag, result["asset_path"],
               "--title", f"{result['app_name']} {result['channel']} "
                          f"v{result['app_version']} (patches {result['patch_version']})",
               "--notes-file", str(notes_file), *repo_args]
        if result["channel"] == "beta":
            cmd.append("--prerelease")
        gh(cmd)
    print(f"Published {tag}")

    # Direct asset URL from the API (never construct it by hand).
    view = gh(["release", "view", tag, "--json", "assets", *repo_args])
    assets = json.loads(view.stdout).get("assets") or []
    download_url = next((a["url"] for a in assets
                         if a.get("name") == result["asset_name"]), "")
    if not download_url and assets:
        download_url = assets[0].get("url", "")

    # Prune: newest `keep` for this app+channel only.
    listing = gh(["release", "list", "--limit", "200",
                  "--json", "tagName,createdAt", *repo_args])
    releases = [{"tag_name": r["tagName"], "created_at": r["createdAt"]}
                for r in json.loads(listing.stdout)]
    for old in prune_candidates(releases, result["app_id"], result["channel"], keep):
        print(f"Pruning old release {old['tag_name']}")
        gh(["release", "delete", old["tag_name"], "--cleanup-tag", "--yes", *repo_args],
           check=False)

    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"download_url={download_url}\n")
    print(download_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
