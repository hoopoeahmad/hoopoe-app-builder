# Setup guide (phone only, no computer needed)

This is written for doing everything from a smartphone browser.
Take it one step at a time. **Never send your passwords, signing keys, or
bot token in any chat** — they only go into GitHub's secret boxes below.

## 1. Create the Telegram bot (2 minutes)

1. Open Telegram and search for **@BotFather** (the official one, blue tick).
2. Send `/newbot`.
3. Give it a name, e.g. `Hoopoe App Builder`.
4. Give it a username ending in `bot`, e.g. `hoopoe_app_builder_bot`.
5. BotFather replies with a **token** like `123456:ABC-DEF...`. Copy it and
   keep it somewhere private for step 3. Do not share it with anyone.
6. Open your new bot and press **Start** (send it any message). This is
   required, otherwise the bot cannot message you.

### Find your chat ID

1. In Telegram, search for **@userinfobot** and press Start.
2. It replies with your numeric **Id**. That number is your chat ID.
   (Alternative: message your bot, then open
   `https://api.telegram.org/bot<YOUR_TOKEN>/getUpdates` in your browser
   and look for `"chat":{"id":...}`.)

## 2. Prepare the signing keys

- **Reseam key:** you already have this from Reseam Manager
  (Settings → signing key backup). It should be a `.p12` file plus its
  password. Keep the original file backed up somewhere safe — if it is
  lost, new builds will not install over your current apps.
- **Morphe key:** generated for you; you will receive the `.p12` file,
  its password, and its alias. Back these up the same way.

The GitHub secret needs the keystore as **base64 text**. If you were given
a ready-made base64 text file, just copy its contents. Otherwise ask for
help converting — do not upload the key file to random websites.

## 3. Add the secrets on GitHub (phone browser)

1. Open `github.com/hoopoeahmad/hoopoe-app-builder` in your phone browser
   and sign in.
2. Tap **Settings** (you may need to scroll the tab bar sideways).
3. Tap **Secrets and variables → Actions**.
4. Tap **New repository secret** and add each of these, one by one,
   exactly with these names:

   | Name | Value |
   |---|---|
   | `TELEGRAM_BOT_TOKEN` | token from BotFather |
   | `TELEGRAM_CHAT_ID` | your numeric chat ID |
   | `RESEAM_KEYSTORE_BASE64` | base64 text of your Reseam `.p12` |
   | `RESEAM_KEYSTORE_PASSWORD` | your Reseam keystore password |
   | `MORPHE_KEYSTORE_BASE64` | base64 text of the Morphe `.p12` |
   | `MORPHE_KEYSTORE_PASSWORD` | Morphe keystore password |
   | `MORPHE_KEY_ALIAS` | Morphe key alias |

   GitHub hides secret values after saving — that is normal. You cannot
   view them again, only replace them.

## 4. Run the first build

1. Open the repo → **Actions** tab.
2. Tap **Check for updates and build** → **Run workflow**.
3. For the first test, pick **one app** (e.g. `youtube`) and
   **stable**, then tap the green **Run workflow** button.
4. Wait for the green tick. You should get a Telegram message with the
   download link. Tap it, download, and install.
5. If it works, run it again with **all / all** to build everything.
   After that, it checks automatically every 6 hours.

If a build fails, the bot sends a failure message with a link to the log.
Send that link for help — logs never contain your secrets.

## 5. Installing the apps — important notes

- **Allow installs from your browser** when Android asks
  (Settings → Apps → your browser → Install unknown apps).
- **YouTube, YouTube Music, Pinterest, Google Photos:** install alongside
  the original apps. For Google sign-in you need **Reseam Keyring**
  (YouTube/YT Music/Pinterest) or **Reseam GmsCore** (Photos) from
  [reseam.app/download](https://reseam.app/download/). Allow Keyring to run
  in the background / autostart, or sign-in may break. Do not uninstall
  Keyring later — that signs the apps out.
- **Instagram:** installs as a clone alongside stock Instagram.
- **GBoard:** installs alongside stock GBoard as **GboardWu**. Go to
  Settings → System → Keyboard, select GboardWu, and set it up again
  (settings and learned words do not carry over).
- **Reddit, Twitter/X, ProtonVPN:** these replace the original app.
  **Uninstall the Play Store version first**, then install the patched
  one. Turn off Play Store auto-update for them so Play does not overwrite
  or fight the patched version. ProtonVPN patches are pinned to an older
  app version on purpose — that is expected.
- **Updates:** when the bot messages you, just download and install over
  the previous build. Same signing key = settings stay.

## 6. Safety reminders

- Do not share this repo link or advertise it. It is public only so the
  download links work without login.
- Keep backups of both signing keys and passwords. Losing a key means
  uninstalling and reinstalling that app fresh.
- If the Telegram bot token ever leaks, open BotFather → `/mybots` →
  your bot → API Token → **Revoke**, then update the GitHub secret.
