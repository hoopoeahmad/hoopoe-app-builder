"""Unit tests: python3 -m unittest discover -s tests -v"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from common import (  # noqa: E402
    asset_name, channel_of_version, clean_app_version, is_built, load_config,
    newest_version, prune_candidates, release_tag, select_channel_release,
    supported_app_version,
)
from notify_telegram import format_failure, format_message  # noqa: E402


class ChannelSelection(unittest.TestCase):
    def test_suffix_classification(self):
        self.assertEqual(channel_of_version("1.24.3"), "stable")
        self.assertEqual(channel_of_version("v1.24.3"), "stable")
        self.assertEqual(channel_of_version("1.25.0-dev.1"), "beta")
        self.assertIsNone(channel_of_version("1.24"))

    def test_madkarma_trap_dev_labelled_stable(self):
        # Forgejo UI labels these Stable; index prerelease flag + suffix say dev.
        releases = [
            {"version": "1.23.1-dev.2", "prerelease": True,
             "created_at": "2026-12-23T10:00:00Z"},
            {"version": "1.23.0", "prerelease": False,
             "created_at": "2026-12-23T09:00:00Z"},
            {"version": "1.23.0-dev.9", "prerelease": True,
             "created_at": "2026-12-22T09:00:00Z"},
        ]
        self.assertEqual(select_channel_release(releases, "stable")["version"], "1.23.0")
        self.assertEqual(select_channel_release(releases, "beta")["version"], "1.23.1-dev.2")

    def test_no_beta_channel(self):
        releases = [{"version": "0.3.0", "prerelease": False}]
        self.assertIsNone(select_channel_release(releases, "beta"))


class Versions(unittest.TestCase):
    def test_newest(self):
        self.assertEqual(newest_version(["20.26.46", "21.51.370", "21.23.492"]),
                         "21.51.370")
        self.assertEqual(newest_version(["12.53.0-prod.01", "12.52.0"]),
                         "12.53.0-prod.01")
        self.assertIsNone(newest_version([]))

    def test_supported_intersection(self):
        patches = [
            {"enabled_by_default": True, "compatibility": {"packages": [
                {"package": "com.example", "versions": ["1.0", "2.0"]}]}},
            {"enabled_by_default": True, "compatibility": {"packages": [
                {"package": "com.example", "versions": ["2.0", "3.0"]}]}},
            {"enabled_by_default": False, "compatibility": {"packages": [
                {"package": "com.example", "versions": ["9.9"]}]}},
            {"enabled_by_default": True, "compatibility": {"packages": [
                {"package": "com.other", "versions": ["5.0"]}]}},
        ]
        self.assertEqual(supported_app_version(patches, "com.example"), "2.0")

    def test_supported_unpinned(self):
        patches = [{"enabled_by_default": True, "compatibility": {"packages": [
            {"package": "com.example", "versions": []}]}}]
        self.assertIsNone(supported_app_version(patches, "com.example"))

    def test_clean_gboard_version(self):
        self.assertEqual(clean_app_version("18.8.3.1022711984-release-arm64-v8a"),
                         "18.8.3.1022711984")
        self.assertEqual(clean_app_version(None), "latest")


class TagsAndState(unittest.TestCase):
    def test_tag_and_asset(self):
        self.assertEqual(release_tag("youtube", "stable", "21.51.370", "1.24.3"),
                         "youtube-stable-v21.51.370-p1.24.3")
        self.assertEqual(
            asset_name("gboard", "beta", "18.8.3.1022711984", "5.3.0-dev.2", ".apk"),
            "gboard-beta-v18.8.3.1022711984-patches-5.3.0-dev.2-arm64.apk")

    def test_is_built_exact(self):
        tags = ["youtube-stable-v21.51.370-p1.24.3"]
        self.assertTrue(is_built(tags, "youtube", "stable", "21.51.370", "1.24.3"))
        self.assertFalse(is_built(tags, "youtube", "beta", "21.51.370", "1.24.3"))
        self.assertFalse(is_built(tags, "youtube", "stable", "21.51.370", "1.24.4"))

    def test_is_built_unpinned(self):
        tags = ["google-photos-stable-v8.4.0.123-p1.23.0"]
        self.assertTrue(is_built(tags, "google-photos", "stable", "latest", "1.23.0"))
        self.assertFalse(is_built(tags, "google-photos", "stable", "latest", "1.23.1"))


class Pruning(unittest.TestCase):
    def test_keeps_newest_two_of_exact_app_channel(self):
        releases = [
            {"tag_name": "youtube-stable-v1-p1", "created_at": "2026-01-01"},
            {"tag_name": "youtube-stable-v2-p2", "created_at": "2026-01-02"},
            {"tag_name": "youtube-stable-v3-p3", "created_at": "2026-01-03"},
            {"tag_name": "youtube-music-stable-v1-p1", "created_at": "2026-01-01"},
            {"tag_name": "youtube-beta-v1-p1", "created_at": "2026-01-01"},
        ]
        old = prune_candidates(releases, "youtube", "stable", keep=2)
        self.assertEqual([r["tag_name"] for r in old], ["youtube-stable-v1-p1"])


class Telegram(unittest.TestCase):
    RESULT = {
        "app_name": "YouTube <b>test</b>", "channel": "beta",
        "app_version": "21.51.370", "patch_version": "1.25.0-dev.1",
        "engine": "reseam", "size_bytes": 100 * 1024 * 1024,
        "sha256": "abc123", "notes": "Needs Keyring & background access",
        "changelog": "- Fix <ads> & stuff\n" + ("word " * 3000),
    }

    def test_escaping_and_truncation(self):
        msg = format_message(self.RESULT, "https://example.com/a.apks?x=1&y=2")
        self.assertLessEqual(len(msg), 4096)
        self.assertIn("&lt;b&gt;test&lt;/b&gt;", msg)
        self.assertIn("Keyring &amp; background", msg)
        self.assertIn("Download APK", msg)          # link survives truncation
        self.assertIn("abc123", msg)                # sha survives truncation
        self.assertNotIn("<ads>", msg)

    def test_failure_message(self):
        msg = format_failure("Reddit", "stable", "https://example.com/run")
        self.assertIn("Reddit", msg)
        self.assertLessEqual(len(msg), 4096)


class Config(unittest.TestCase):
    def test_nine_apps_proton_stable_only(self):
        config = load_config()
        self.assertEqual(len(config["apps"]), 9)
        proton = next(a for a in config["apps"] if a["id"] == "protonvpn")
        self.assertEqual(proton["channels"], ["stable"])
        slots = sum(len(a["channels"]) for a in config["apps"])
        self.assertEqual(slots, 17)
        for app in config["apps"]:
            self.assertIn(app["source"], config["sources"])
            self.assertTrue(app["package"])
        # Trust keys pinned for every Reseam source.
        for src in config["sources"].values():
            if src["engine"] == "reseam":
                self.assertRegex(src["trust_key"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
