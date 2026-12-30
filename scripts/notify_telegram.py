#!/usr/bin/env python3
"""Send a Telegram bot message about a published build (or a failure).

Secrets come from env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID.
Missing secrets -> warn and exit 0 (never fail the build).
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
from datetime import datetime, timedelta, timezone
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_LEN = 4096


def _esc(text) -> str:
    return html.escape(str(text or ""), quote=False)


ALIASES = {
    "twitter": ["x", "twitter"],
    "youtube": ["youtube"],
    "youtube-music": ["youtube music"],
    "google-photos": ["google photos", "photos"],
    "gboard": ["gboard", "g board"],
    "protonvpn": ["protonvpn", "proton vpn"],
    "instagram": ["instagram"],
    "pinterest": ["pinterest"],
    "reddit": ["reddit"],
}


def _clean_changelog(raw: str, app_id: str, app_name: str) -> str:
    """Keep only changelog sections about this app (plus generic ones),
    converted to clean Telegram HTML bullets."""
    text = (raw or "").strip()
    if not text:
        return ""
    aliases = ALIASES.get(app_id, [app_name.lower()])
    # Split into sections by **Heading** or ## Heading lines.
    sections, current = [], [None, []]
    for line in text.splitlines():
        m = re.match(r"^\s*(?:\*\*(.+?)\*\*|#{1,4}\s+(.+))\s*$", line)
        if m:
            sections.append(current)
            current = [(m.group(1) or m.group(2)).strip(), []]
        else:
            current[1].append(line)
    sections.append(current)

    def relevant(heading):
        if heading is None:
            return False
        h = heading.lower()
        if any(a == h or a in h.split() or f"in {a}" in h or h.endswith(a)
               for a in aliases):
            return True
        # Generic sections that affect every app using that sign-in etc.
        return "sign in with google" in h or "google sign-in" in h

    chosen = [sec for sec in sections if relevant(sec[0])]
    if not chosen:
        # This patch release changed other apps only. Say so plainly
        # instead of dumping their changelog into this app's message.
        return (f"No {app_name}-specific changes in this patch release; "
                "it updates other apps in the bundle. The patches above "
                "were re-applied with the new bundle.")
    out = []
    for heading, lines in chosen:
        body = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            line = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", line)  # md links
            line = line.replace("**", "").replace("`", "")
            if line.startswith(("- ", "* ", "• ")):
                body.append("• " + _esc(line[2:].strip()))
            elif re.match(r"^(thanks|this is a pre-release)", line, re.I):
                continue
            else:
                body.append(_esc(line))
        if body:
            if heading:
                out.append(f"<b>{_esc(heading)}</b>")
            out.extend(body)
    return "\n".join(out)



def _fmt_date(iso: str, with_time: bool = False) -> str:
    """ISO timestamp -> '29 Dec 2026' or '29 Dec 2026 · 12:52 AM IST'."""
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ist = dt.astimezone(timezone(timedelta(hours=5, minutes=30)))
    if with_time:
        return ist.strftime("%d %b %Y · %I:%M %p IST").lstrip("0")
    return ist.strftime("%d %b %Y").lstrip("0")

def _expandable(title: str, body: str) -> str:
    return f"<b>{title}</b>\n<blockquote expandable>{body}</blockquote>"


def format_message(result: dict, download_url: str) -> str:
    """Clean, legible HTML message; patches + changelog in expandable
    quotes (collapsed until tapped). Guaranteed <= 4096 chars."""
    channel = "Beta patches" if result["channel"] == "beta" else "Stable"
    engine = {"reseam": "Reseam", "morphe": "Morphe"}.get(
        result.get("engine", ""), result.get("engine", ""))
    size_mb = result.get("size_bytes", 0) / (1024 * 1024)
    head = (
        f"🪶 <b>{_esc(result['app_name'])}</b> · {channel}\n"
        "━━━━━━━━━━━━━━━\n"
        f"📱 App version   <b>{_esc(result['app_version'])}</b>\n"
        f"🧩 Patches        <b>{_esc(result['patch_version'])}</b>"
        f" · {_esc(engine)}\n"
        f"📦 Size              {size_mb:.1f} MB · arm64-v8a\n"
    )
    patch_date = _fmt_date(result.get("patch_date") or "")
    if patch_date:
        head = head.replace(f" · {_esc(engine)}\n",
                            f" · {_esc(engine)} · {patch_date}\n")
    built = _fmt_date(result.get("built_at") or "", with_time=True)
    if built:
        head += f"🕐 Built             {built}\n"
    if result.get("notes"):
        head += f"\nℹ️ <i>{_esc(result['notes'])}</i>\n"
    tail = (
        f"\n🔐 SHA-256\n<code>{_esc(result.get('sha256', ''))}</code>\n\n"
        f'⬇️ <b><a href="{html.escape(download_url, quote=True)}">'
        "Download APK</a></b>"
    )
    patches = result.get("applied_patches") or []
    patch_lines = [f"• {_esc(p.get('name', ''))}" for p in patches
                   if p.get("name")]
    changes = _clean_changelog(result.get("changelog") or "",
                               result.get("app_id", ""),
                               result.get("app_name", ""))

    def build(p_lines, change_text):
        parts = [head]
        if p_lines:
            parts.append("\n" + _expandable(
                f"🧩 Applied patches ({len(patches)})",
                "\n".join(p_lines)) + "\n")
        if change_text:
            parts.append("\n" + _expandable("📝 What's new", change_text)
                         + "\n")
        parts.append(tail)
        return "".join(parts)

    msg = build(patch_lines, changes)
    if len(msg) <= MAX_LEN:
        return msg
    # Too long: trim changelog first, then patch list, keeping head+link.
    for keep in (1200, 800, 400, 0):
        trimmed = changes[:keep].rsplit("\n", 1)[0] + ("…" if keep else "")
        msg = build(patch_lines, trimmed if keep else "")
        if len(msg) <= MAX_LEN:
            return msg
    while patch_lines and len(msg) > MAX_LEN:
        patch_lines = patch_lines[:max(0, len(patch_lines) - 10)]
        shown = patch_lines + [f"• …and {len(patches) - len(patch_lines)} more"]
        msg = build(shown, "")
    return (head + tail) if len(head + tail) <= MAX_LEN else head[:MAX_LEN]


def format_failure(app_name: str, channel: str, run_url: str = "") -> str:
    msg = (f"⚠️ <b>{_esc(app_name)}</b> · {_esc(channel)}\n"
           "━━━━━━━━━━━━━━━\n"
           "Build failed. It will be retried at the next check.")
    if run_url:
        msg += f"\n<a href=\"{html.escape(run_url, quote=True)}\">View build log</a>"
    return msg[:MAX_LEN]


def format_heartbeat() -> str:
    """Weekly 'still alive' message: proves the schedule itself is running,
    so silence becomes a signal. Stats are best-effort from the GitHub API."""
    repo = os.environ.get("GITHUB_REPOSITORY", "hoopoeahmad/hoopoe-app-builder")
    lines = ["🪶 <b>Hoopoe App Builder</b> · Weekly heartbeat",
             "━━━━━━━━━━━━━━━",
             "✅ Checker is alive and running every 6 hours."]
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/releases?per_page=100",
            headers={"Accept": "application/vnd.github+json",
                     "User-Agent": "hoopoe-app-builder"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            releases = json.loads(resp.read().decode())
        if releases:
            latest = max(r.get("published_at") or "" for r in releases)
            lines.append(f"📦 {len(releases)} releases live · "
                         f"last build {_fmt_date(latest)}")
    except Exception as exc:  # noqa: BLE001 - stats are optional
        print(f"WARN: heartbeat stats failed: {exc}", file=sys.stderr)
    lines.append("No message for over a week = check the repo.")
    return "\n".join(lines)[:MAX_LEN]


def format_check_report(count: int, matrix_json: str) -> str:
    """Report after every scheduled 6-hourly check: did it run, and did it
    find anything? Silence then means the checker itself is broken."""
    ist = timezone(timedelta(hours=5, minutes=30))
    now = datetime.now(ist).strftime("%d %b %Y · %I:%M %p IST")
    lines = ["🪶 <b>Hoopoe App Builder</b> · Update check",
             "━━━━━━━━━━━━━━━",
             f"🕐 Checked {now}"]
    if count <= 0:
        lines.append("✅ No new patches. Everything is up to date.")
        lines.append("Next check in about 6 hours.")
    else:
        lines.append(f"🔄 Found {count} update(s) — building now:")
        try:
            entries = json.loads(matrix_json or "{}").get("include") or []
        except Exception:  # noqa: BLE001
            entries = []
        for item in entries:
            e = item.get("entry") or item
            lines.append(f"• <b>{_esc(e.get('app_name'))}</b> · "
                         f"{_esc(e.get('channel'))} · patches "
                         f"{_esc(e.get('patch_version'))}")
        lines.append("Download links will follow when builds finish.")
    return "\n".join(lines)[:MAX_LEN]


def send(text: str) -> bool:
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        print("WARN: TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID not set; "
              "skipping Telegram notification.", file=sys.stderr)
        return False
    payload = urllib.parse.urlencode({
        "chat_id": chat_id, "text": text, "parse_mode": "HTML",
        "disable_web_page_preview": "true",
    }).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage", data=payload)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            ok = json.loads(resp.read().decode()).get("ok", False)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        print(f"WARN: Telegram send failed: HTTP {exc.code}: {detail}",
              file=sys.stderr)
        return False
    except Exception as exc:  # noqa: BLE001 - notification must not fail build
        print(f"WARN: Telegram send failed: {exc}", file=sys.stderr)
        return False
    print("Telegram notification sent." if ok else "WARN: Telegram API not ok")
    return bool(ok)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--result", help="build-result.json from build_app.py")
    ap.add_argument("--download-url", default="")
    ap.add_argument("--failure-app", default="")
    ap.add_argument("--failure-channel", default="")
    ap.add_argument("--run-url", default=os.environ.get("RUN_URL", ""))
    ap.add_argument("--heartbeat", action="store_true",
                    help="send the weekly still-alive message")
    ap.add_argument("--check-report", action="store_true",
                    help="report a scheduled update check (env: CHECK_COUNT, CHECK_MATRIX)")
    args = ap.parse_args()
    if args.check_report:
        ok = send(format_check_report(
            int(os.environ.get("CHECK_COUNT") or 0),
            os.environ.get("CHECK_MATRIX") or ""))
    elif args.heartbeat:
        ok = send(format_heartbeat())
    elif args.failure_app:
        ok = send(format_failure(args.failure_app, args.failure_channel,
                                 args.run_url))
    else:
        result = json.loads(Path(args.result).read_text(encoding="utf-8"))
        ok = send(format_message(result, args.download_url))
    # A missed notification must be visible: fail the step (the build
    # itself already published; this only marks the notify step red).
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
