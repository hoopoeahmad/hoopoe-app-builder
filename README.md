# Hoopoe App Builder

> **⚠️ Personal use only.**
> This repository builds patched apps for my own phone only.
> **Please do not download, use, or redistribute builds from this repository.**
> If you want patched apps, please patch them yourself with the official
> tools linked below. This project is not affiliated with Reseam, Morphe,
> or any app developer.

## What it does

Every 6 hours, GitHub Actions checks the patch sources below for new
stable or beta (developer) patches. When something changed, it builds the
app for **arm64-v8a only**, with **all default patches**, signs it with my
own key, publishes it as a GitHub Release, and sends me a Telegram message
with the details and a direct download link. Only the latest 2 releases per
app and channel are kept.

| App | Patch source | Channels |
|---|---|---|
| GBoard | Morphe, [jasonwu community](https://github.com/jasonwu1994/Gboard-patches) | stable + beta |
| Google Photos | Reseam, madkarma community | stable + beta |
| Instagram | [Reseam official](https://reseam.app) | stable + beta |
| Pinterest | Reseam official | stable + beta |
| ProtonVPN | Reseam, cossale community | stable only |
| Reddit | Reseam official | stable + beta |
| Twitter/X | Reseam official | stable + beta |
| YouTube | Reseam official | stable + beta |
| YouTube Music | Reseam official | stable + beta |

## How it works

1. `scripts/check_updates.py` polls each patch source's release index,
   works out the exact stock app version the patches support, and compares
   it with this repo's existing Releases (that is the state — no state file).
2. For each changed app+channel, `scripts/fetch_stock.py` downloads the
   exact stock version (APKPure via apkeep → APKMirror → Uptodown) and
   validates package, version, dex and arm64 contents.
3. `scripts/build_app.py` patches with the Reseam CLI
   (`--preset recommended --abi arm64-v8a`) or Morphe desktop
   (`--striplibs arm64-v8a`, default patches), signing with my keys.
4. `scripts/publish_release.py` creates the Release (beta = prerelease)
   with SHA-256 in the notes and prunes old releases.
5. `scripts/notify_telegram.py` sends the Telegram message. If Telegram
   secrets are missing, notification is skipped with a warning.

Manual runs: Actions tab → *Check for updates and build* → *Run workflow*
(choose app, channel, and force-rebuild if needed).

## Secrets required

Set in **Settings → Secrets and variables → Actions** (see
[SETUP.md](SETUP.md) for phone-friendly steps):

| Secret | What it is |
|---|---|
| `RESEAM_KEYSTORE_BASE64` | My Reseam signing keystore (`.p12`), base64-encoded |
| `RESEAM_KEYSTORE_PASSWORD` | Password for that keystore |
| `MORPHE_KEYSTORE_BASE64` | My Morphe signing keystore (`.p12`), base64-encoded |
| `MORPHE_KEYSTORE_PASSWORD` | Password for that keystore |
| `MORPHE_KEY_ALIAS` | Key alias inside the Morphe keystore |
| `TELEGRAM_BOT_TOKEN` | Telegram bot token from BotFather |
| `TELEGRAM_CHAT_ID` | My Telegram chat ID with the bot |

Secrets are never logged; keystores are decoded to a temp folder outside
the workspace and shredded after each build.

## Disclaimer

Patching apps can break them and may go against an app's terms of service.
Builds here are for my personal use on my own device. I accept the risk of
using them; nobody else is invited to. Patch sources belong to their
authors — credit and thanks to the Reseam team, the Morphe team, and the
community patch authors (jasonwu, madkarma, cossale).


## Risk acceptance (owner, 2026-12-29)

This repository and its releases are **public by the owner's explicit
choice**, to keep GitHub Actions minutes unlimited and direct download
links working. The owner understands public patched APKs are distribution,
that a "personal use only" notice is not legal protection, and accepts
the takedown/account risk. Do not share or advertise this repository.
