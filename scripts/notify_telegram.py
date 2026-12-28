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
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_LEN = 4096


def _esc(text) -> str:
    return html.escape(str(text or ""), quote=False)


def format_message(result: dict, download_url: str) -> str:
    """HTML parse_mode message, guaranteed <= 4096 chars."""
    channel_label = "beta (developer patches)" if result["channel"] == "beta" else "stable"
    size_mb = result.get("size_bytes", 0) / (1024 * 1024)
    head = (
        f"🆕 <b>{_esc(result['app_name'])}</b> — {_esc(channel_label)}\n"
        f"App version: <b>{_esc(result['app_version'])}</b>\n"
        f"Patches: <b>{_esc(result['patch_version'])}</b> "
        f"({_esc(result.get('engine', ''))})\n"
        f"Size: {size_mb:.1f} MB · arm64-v8a\n"
    )
    tail = (
        f"\nSHA-256: <code>{_esc(result.get('sha256', ''))}</code>\n"
        f"⬇️ <a href=\"{html.escape(download_url, quote=True)}\">Download APK</a>"
    )
    notes = result.get("notes") or ""
    changes = (result.get("changelog") or "").strip()
    # Strip markdown-ish noise from changelogs for a clean summary.
    changes = "\n".join(
        line.strip(" #-*") for line in changes.splitlines() if line.strip())
    body = ""
    if notes:
        body += f"\nℹ️ {_esc(notes)}\n"
    if changes:
        body += f"\n<b>Changes:</b>\n{_esc(changes)}\n"
    msg = head + body + tail
    if len(msg) <= MAX_LEN:
        return msg
    # Truncate the changes section, keeping head, notes and the link intact.
    room = MAX_LEN - len(head) - len(tail) - len(f"\nℹ️ {_esc(notes)}\n") - 40
    if room < 0:
        return (head + tail)[:MAX_LEN]
    truncated = _esc(changes[:room].rsplit(" ", 1)[0]) + "…"
    msg = head + (f"\nℹ️ {_esc(notes)}\n" if notes else "") \
        + f"\n<b>Changes:</b>\n{truncated}\n" + tail
    return msg[:MAX_LEN]


def format_failure(app_name: str, channel: str, run_url: str = "") -> str:
    msg = (f"⚠️ <b>{_esc(app_name)}</b> ({_esc(channel)}) build failed.\n"
           "It will be retried at the next check.")
    if run_url:
        msg += f"\n<a href=\"{html.escape(run_url, quote=True)}\">View build log</a>"
    return msg[:MAX_LEN]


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
    args = ap.parse_args()
    if args.failure_app:
        send(format_failure(args.failure_app, args.failure_channel, args.run_url))
    else:
        result = json.loads(Path(args.result).read_text(encoding="utf-8"))
        send(format_message(result, args.download_url))
    return 0  # always: notification problems never fail a build


if __name__ == "__main__":
    raise SystemExit(main())
