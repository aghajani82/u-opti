import contextlib
import importlib.util
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock


source = Path(__file__).resolve().parents[1] / "modules/docker-3xui-db-restore.py"
spec = importlib.util.spec_from_file_location("restore", source)
restore = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restore)


def create_database(path, values, sub_id):
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT);
            CREATE TABLE inbounds (enable INTEGER, settings TEXT);
            CREATE TABLE clients (enable INTEGER, sub_id TEXT);
        """)
        db.executemany("INSERT INTO settings (key, value) VALUES (?, ?)", values.items())
        db.execute("INSERT INTO clients VALUES (1, ?)", (sub_id,))


def manual_json_route(public, backend, port=2095):
    return (
        "# Custom JSON Subscription Route\n"
        f"location ^~ {public} {{\n"
        f"    proxy_pass http://127.0.0.1:{port}{backend};\n"
        "\n"
        "    proxy_http_version 1.1;\n"
        "\n"
        "    proxy_set_header Host $host;\n"
        "    proxy_set_header X-Real-IP $remote_addr;\n"
        "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "    proxy_set_header X-Forwarded-Proto $scheme;\n"
        "\n"
        "    proxy_read_timeout 1d;\n"
        "    proxy_send_timeout 1d;\n"
        "\n"
        "    proxy_buffering off;\n"
        "    proxy_request_buffering off;\n"
        "\n"
        "    proxy_redirect off;\n"
        "}\n"
    )


class RestoreTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.base = root / "01"
        self.nginx = root / "nginx"
        self.site = self.nginx / "sites-available/3xui-example.org"
        self.live = self.base / "db/x-ui.db"
        self.source = root / "backup.db"
        self.snippet = self.nginx / "u-opti-3xui-subscription-example.org/public-url.conf"
        self.live.parent.mkdir(parents=True)
        self.site.parent.mkdir(parents=True)
        enabled = self.nginx / "sites-enabled"
        enabled.mkdir()
        (enabled / self.site.name).symlink_to(self.site)
        (self.base / "state.env").write_text(
            "DOMAIN=example.org\nCONTAINER_NAME=3xui-01\nSUBSCRIPTION_PORT=2095\n"
        )
        self.compat = self.base / "compat.env"
        self.compat.write_text("WEB_BASE_PATH=/new-panel/\n")
        self.site.write_text(
            "# U-OPTI-MANAGED-3XUI-NGINX\n"
            "# Web Base Path: /new-panel/\n"
            "    location = /new-panel {\n"
            "        return 301 /new-panel/;\n"
            "    }\n"
            "    location ^~ /new-panel/ {\n"
            "    }\n"
            "    # Sanaei Subscription\n"
        )
        create_database(self.live, {
            "webBasePath": "/new-panel/", "webPort": "2053", "subListen": "127.0.0.1",
            "subPort": "2095", "secret": "destination-secret", "subURI": "https://example.org/sub/",
        }, "destination")
        create_database(self.source, {
            "webBasePath": "/old-panel/", "webPort": "2087", "subPort": "2096",
            "subPath": "/old-backend/", "subURI": "https://kolbe1.ir/old-sub/",
            "subClashEnable": "true", "subClashPath": "/clash-backend/",
            "subClashURI": "https://kolbe1.ir/mihomo/",
            "subJsonEnable": "true", "subJsonPath": "/json-backend/",
            "subJsonURI": "https://kolbe1.ir/custom-json/",
        }, "original-client")

    def do_restore(self, failure=None):
        def command(*args, **kwargs):
            if args[:2] == ("docker", "inspect"):
                return "true"
            return ""

        with mock.patch.object(restore, "run", side_effect=command), \
             mock.patch.object(restore.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(restore, "verify_routes", side_effect=failure) as verify, \
             mock.patch("builtins.input", return_value="y"):
            restore.restore_locked("01", self.base, self.source, self.nginx)
            return verify.call_args.args

    def test_foreign_https_urls_are_remapped_and_all_paths_are_preserved(self):
        _, panel, routes, subs, _ = self.do_restore()
        self.assertEqual(panel, "/old-panel/")
        self.assertIn(("subURI", "/old-sub/", "/sub/"), routes)
        self.assertIn(("subClashURI", "/mihomo/", "/clash-backend/"), routes)
        self.assertIn(("subJsonURI", "/custom-json/", "/json-backend/"), routes)
        self.assertEqual(subs, ["original-client"])
        with contextlib.closing(restore.read_db(self.live)) as db:
            config = restore.settings(db)
        self.assertEqual(config["webPort"], "2053")
        self.assertEqual(config["subPort"], "2095")
        self.assertEqual(config["secret"], "destination-secret")
        self.assertEqual(config["subURI"], "https://example.org/old-sub/")
        self.assertEqual(config["subClashURI"], "https://example.org/mihomo/")
        self.assertEqual(config["subJsonURI"], "https://example.org/custom-json/")
        self.assertEqual(config["subPath"], "/sub/")
        managed = self.snippet.with_name("restored-formats.conf").read_text()
        self.assertIn("127.0.0.1:2095/clash-backend/;", managed)
        self.assertIn("127.0.0.1:2095/json-backend/;", managed)
        self.assertIn("rewrite ^/old-sub/(.*)$ /sub/$1 last;", self.snippet.read_text())
        self.assertIn("location ^~ /old-panel/ {", self.site.read_text())
        self.assertEqual(self.compat.read_text(), "WEB_BASE_PATH=/old-panel/\n")
        self.assertEqual(restore.subscription_ids(self.live), ["original-client"])
        # The imported export stays untouched; only the staged destination copy is rewritten.
        with contextlib.closing(restore.read_db(self.source)) as db:
            source_config = restore.settings(db)
        self.assertEqual(source_config["subURI"], "https://kolbe1.ir/old-sub/")
        self.assertEqual(source_config["subClashURI"], "https://kolbe1.ir/mihomo/")
        self.assertEqual(source_config["subJsonURI"], "https://kolbe1.ir/custom-json/")

    def test_failed_check_restores_database_site_and_preserves_custom_files(self):
        original_site = self.site.read_bytes()
        self.snippet.parent.mkdir()
        sibling = self.snippet.parent / "custom.conf"
        sibling.write_text("custom")
        with self.assertRaises(restore.RestoreError):
            self.do_restore(restore.RestoreError("HTTPS check failed"))
        self.assertEqual(self.site.read_bytes(), original_site)
        self.assertEqual(self.compat.read_text(), "WEB_BASE_PATH=/new-panel/\n")
        self.assertFalse(self.snippet.exists())
        self.assertEqual(sibling.read_text(), "custom")
        self.assertEqual(restore.subscription_ids(self.live), ["destination"])

    def set_clash_paths(self, public, backend):
        with contextlib.closing(sqlite3.connect(self.live)) as db, db:
            db.executemany("INSERT INTO settings (key, value) VALUES (?, ?)", (
                ("subClashEnable", "true"),
                ("subClashPath", backend),
                ("subClashURI", f"https://example.org{public}"),
            ))

    def set_json_paths(self, public, backend):
        with contextlib.closing(sqlite3.connect(self.live)) as db, db:
            db.executemany("INSERT INTO settings (key, value) VALUES (?, ?)", (
                ("subJsonEnable", "true"),
                ("subJsonPath", backend),
                ("subJsonURI", f"https://example.org{public}"),
            ))

    def test_sync_adds_https_route_and_does_not_reload_twice(self):
        self.set_clash_paths("/mihomo/", "/clash-backend/")
        db_before = self.live.read_bytes()
        snippet = self.snippet.with_name("restored-formats.conf")
        with mock.patch.object(restore, "run") as run:
            restore.sync_subscription_formats(self.base, self.nginx)
            restore.sync_subscription_formats(self.base, self.nginx)
        self.assertIn("include " + str(snippet.parent / "*.conf") + ";", self.site.read_text())
        self.assertIn("location ^~ /mihomo/ {", snippet.read_text())
        self.assertIn("proxy_pass http://127.0.0.1:2095/clash-backend/;", snippet.read_text())
        self.assertEqual(self.live.read_bytes(), db_before)
        self.assertEqual(run.call_args_list.count(mock.call("systemctl", "reload", "nginx")), 1)

    def test_sync_refuses_sub_path_overlap_before_nginx_change(self):
        self.set_clash_paths("/mihomo/", "/sub/")
        before = self.site.read_bytes()
        with mock.patch.object(restore, "run") as run, self.assertRaisesRegex(restore.RestoreError, "Keep /sub/"):
            restore.sync_subscription_formats(self.base, self.nginx)
        self.assertEqual(self.site.read_bytes(), before)
        self.assertFalse(self.snippet.parent.exists())
        run.assert_not_called()

    def test_sync_restores_files_if_nginx_rejects_route(self):
        self.set_clash_paths("/mihomo/", "/clash-backend/")
        self.snippet.parent.mkdir()
        snippet = self.snippet.with_name("restored-formats.conf")
        snippet.write_text("# old route\n")
        before = self.site.read_bytes()
        fail = subprocess.CalledProcessError(1, "nginx")
        with mock.patch.object(restore, "run", side_effect=["", fail, "", ""]):
            with self.assertRaises(subprocess.CalledProcessError):
                restore.sync_subscription_formats(self.base, self.nginx)
        self.assertEqual(self.site.read_bytes(), before)
        self.assertEqual(snippet.read_text(), "# old route\n")

    def test_change_clash_path_updates_panel_and_nginx_together(self):
        self.set_clash_paths("/mihomo/", "/clash-backend/")
        original = restore.subscription_ids(self.live)
        with mock.patch.object(restore, "run", return_value="true") as run, \
             mock.patch.object(restore, "verify_routes") as verify:
            restore.sync_subscription_formats(self.base, self.nginx, clash_path="new-clash")
        with contextlib.closing(restore.read_db(self.live)) as db:
            config = restore.settings(db)
        self.assertEqual(config["subClashPath"], "/new-clash/")
        self.assertEqual(config["subClashURI"], "https://example.org/new-clash/")
        self.assertEqual(config["subURI"], "https://example.org/sub/")
        self.assertEqual(restore.subscription_ids(self.live), original)
        self.assertIn("proxy_pass http://127.0.0.1:2095/new-clash/;",
                      self.snippet.with_name("restored-formats.conf").read_text())
        run.assert_any_call("docker", "stop", "3xui-01", timeout=60)
        run.assert_any_call("docker", "start", "3xui-01", timeout=60)
        self.assertEqual(verify.call_args.args[2], [("subClashURI", "/new-clash/", "/new-clash/")])
        self.assertEqual(len(list(self.base.glob("pre-clash-path-*/x-ui.db"))), 1)

    def test_change_clash_path_rolls_back_failed_https_probe(self):
        self.set_clash_paths("/mihomo/", "/clash-backend/")
        before = self.site.read_bytes()
        with mock.patch.object(restore, "run", return_value="true") as run, \
             mock.patch.object(restore, "verify_routes", side_effect=restore.RestoreError("Invalid YAML")):
            with self.assertRaisesRegex(restore.RestoreError, "Invalid YAML"):
                restore.sync_subscription_formats(self.base, self.nginx, clash_path="/new-clash/")
        with contextlib.closing(restore.read_db(self.live)) as db:
            config = restore.settings(db)
        self.assertEqual(config["subClashPath"], "/clash-backend/")
        self.assertEqual(config["subClashURI"], "https://example.org/mihomo/")
        self.assertEqual(self.site.read_bytes(), before)
        self.assertFalse(self.snippet.with_name("restored-formats.conf").exists())
        self.assertEqual(run.call_args_list.count(mock.call("docker", "start", "3xui-01", timeout=60)), 2)

    def test_change_clash_path_rejects_full_url_before_stopping(self):
        self.set_clash_paths("/mihomo/", "/clash-backend/")
        with mock.patch.object(restore, "run") as run, self.assertRaisesRegex(restore.RestoreError, "Enter a Clash path"):
            restore.sync_subscription_formats(self.base, self.nginx, clash_path="https://example.org/mihomo/")
        run.assert_not_called()

    def test_change_clash_path_rejects_standard_path_before_stopping(self):
        self.set_clash_paths("/mihomo/", "/clash-backend/")
        with mock.patch.object(restore, "run") as run, self.assertRaisesRegex(restore.RestoreError, "Keep /sub/"):
            restore.sync_subscription_formats(self.base, self.nginx, clash_path="/sub/")
        run.assert_not_called()

    def test_change_json_path_updates_panel_and_nginx_together(self):
        self.set_clash_paths("/mihomo/", "/clash-backend/")
        self.set_json_paths("/json/", "/json-backend/")
        original = restore.subscription_ids(self.live)
        with mock.patch.object(restore, "run", return_value="true") as run, \
             mock.patch.object(restore, "verify_routes") as verify:
            restore.sync_subscription_formats(self.base, self.nginx, json_path="new-json")
        with contextlib.closing(restore.read_db(self.live)) as db:
            config = restore.settings(db)
        self.assertEqual(config["subJsonPath"], "/new-json/")
        self.assertEqual(config["subJsonURI"], "https://example.org/new-json/")
        self.assertEqual(config["subClashPath"], "/clash-backend/")
        self.assertEqual(config["subClashURI"], "https://example.org/mihomo/")
        self.assertEqual(config["subURI"], "https://example.org/sub/")
        self.assertEqual(restore.subscription_ids(self.live), original)
        managed = self.snippet.with_name("restored-formats.conf").read_text()
        self.assertIn("location ^~ /new-json/ {", managed)
        self.assertIn("proxy_pass http://127.0.0.1:2095/new-json/;", managed)
        run.assert_any_call("docker", "stop", "3xui-01", timeout=60)
        run.assert_any_call("docker", "start", "3xui-01", timeout=60)
        self.assertEqual(verify.call_args.args[2], [("subJsonURI", "/new-json/", "/new-json/")])
        self.assertEqual(len(list(self.base.glob("pre-json-path-*/x-ui.db"))), 1)

    def test_change_json_path_normalizes_supported_user_inputs(self):
        self.set_json_paths("/json/", "/json/")
        variants = (
            ("my-json", "/my-json/"),
            ("/my-json/", "/my-json/"),
            ("Json_2026", "/Json_2026/"),
            ("/nested/v2-json/", "/nested/v2-json/"),
            ("  /json-v2/  ", "/json-v2/"),
        )
        with mock.patch.object(restore, "run", return_value="true"), \
             mock.patch.object(restore, "verify_routes"):
            for supplied, expected in variants:
                with self.subTest(supplied=supplied):
                    restore.sync_subscription_formats(
                        self.base, self.nginx, json_path=supplied
                    )
                    with contextlib.closing(restore.read_db(self.live)) as db:
                        config = restore.settings(db)
                    self.assertEqual(config["subJsonPath"], expected)
                    self.assertEqual(
                        config["subJsonURI"], f"https://example.org{expected}"
                    )
                    managed = self.snippet.with_name("restored-formats.conf").read_text()
                    self.assertIn(f"location ^~ {expected} {{", managed)
                    self.assertIn(
                        f"proxy_pass http://127.0.0.1:2095{expected};", managed
                    )

    def test_change_json_path_rolls_back_failed_https_probe(self):
        self.set_json_paths("/json/", "/json-backend/")
        before = self.site.read_bytes()
        with mock.patch.object(restore, "run", return_value="true") as run, \
             mock.patch.object(restore, "verify_routes", side_effect=restore.RestoreError("Invalid JSON")):
            with self.assertRaisesRegex(restore.RestoreError, "Invalid JSON"):
                restore.sync_subscription_formats(self.base, self.nginx, json_path="/new-json/")
        with contextlib.closing(restore.read_db(self.live)) as db:
            config = restore.settings(db)
        self.assertEqual(config["subJsonPath"], "/json-backend/")
        self.assertEqual(config["subJsonURI"], "https://example.org/json/")
        self.assertEqual(self.site.read_bytes(), before)
        self.assertFalse(self.snippet.with_name("restored-formats.conf").exists())
        self.assertEqual(run.call_args_list.count(mock.call("docker", "start", "3xui-01", timeout=60)), 2)

    def test_change_json_path_rejects_unsafe_and_conflicting_paths(self):
        self.set_json_paths("/json/", "/json-backend/")
        for candidate in (
            "https://example.org/json/", "/sub/", "/12345/xhttp/", "/mihomo/",
            "bad path", "../json", "nested//json", "json?format=1", "/smite-node/private/",
        ):
            if candidate == "/mihomo/":
                self.set_clash_paths("/mihomo/", "/clash-backend/")
            with mock.patch.object(restore, "run") as run, self.assertRaises(restore.RestoreError):
                restore.sync_subscription_formats(self.base, self.nginx, json_path=candidate)
            run.assert_not_called()

    def test_sync_migrates_stale_manual_json_route_to_database_authority(self):
        self.set_json_paths("/current-public/", "/current-backend/")
        legacy = self.snippet.with_name("json-custom-path.conf")
        legacy.parent.mkdir(parents=True)
        old_content = manual_json_route("/previous-public/", "/previous-backend/")
        legacy.write_text(old_content)
        database_before = self.live.read_bytes()

        with mock.patch.object(restore, "run") as run:
            restore.sync_subscription_formats(self.base, self.nginx)
            restore.sync_subscription_formats(self.base, self.nginx)

        self.assertFalse(legacy.exists())
        managed = self.snippet.with_name("restored-formats.conf").read_text()
        self.assertIn("location ^~ /current-public/ {", managed)
        self.assertIn(
            "proxy_pass http://127.0.0.1:2095/current-backend/;", managed
        )
        self.assertNotIn("/previous-public/", managed)
        self.assertNotIn("/previous-backend/", managed)
        self.assertEqual(self.live.read_bytes(), database_before)

        backups = list(self.base.glob("pre-json-route-migration-*/json-custom-path.conf"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), old_content)
        self.assertEqual(
            run.call_args_list.count(mock.call("systemctl", "reload", "nginx")), 1
        )
        run.assert_any_call("nginx", "-t")

    def test_sync_refuses_unrecognized_legacy_json_route_without_changes(self):
        self.set_json_paths("/current-public/", "/current-backend/")
        legacy = self.snippet.with_name("json-custom-path.conf")
        legacy.parent.mkdir(parents=True)
        unsafe = manual_json_route(
            "/previous-public/", "/previous-backend/"
        ).replace("127.0.0.1", "198.51.100.10")
        legacy.write_text(unsafe)
        original_site = self.site.read_bytes()
        original_database = self.live.read_bytes()

        with mock.patch.object(restore, "run") as run, \
             self.assertRaisesRegex(restore.RestoreError, "not a recognized"):
            restore.sync_subscription_formats(self.base, self.nginx)

        self.assertEqual(self.site.read_bytes(), original_site)
        self.assertEqual(self.live.read_bytes(), original_database)
        self.assertEqual(legacy.read_text(), unsafe)
        self.assertFalse(self.snippet.with_name("restored-formats.conf").exists())
        run.assert_not_called()

    def test_sync_migrates_the_previous_manual_json_route(self):
        self.set_json_paths("/json/", "/json/")
        legacy = self.snippet.with_name("json-custom-path.conf")
        legacy.parent.mkdir(parents=True)
        legacy.write_text(
            "# Custom JSON Subscription Route\n"
            "location ^~ /json/ {\n"
            "    proxy_pass http://127.0.0.1:2095/json/;\n"
            "\n"
            "    proxy_http_version 1.1;\n"
            "\n"
            "    proxy_set_header Host $host;\n"
            "    proxy_set_header X-Real-IP $remote_addr;\n"
            "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            "    proxy_set_header X-Forwarded-Proto $scheme;\n"
            "\n"
            "    proxy_read_timeout 1d;\n"
            "    proxy_send_timeout 1d;\n"
            "\n"
            "    proxy_buffering off;\n"
            "    proxy_request_buffering off;\n"
            "\n"
            "    proxy_redirect off;\n"
            "}\n"
        )
        with mock.patch.object(restore, "run") as run:
            restore.sync_subscription_formats(self.base, self.nginx)
        self.assertFalse(legacy.exists())
        managed = self.snippet.with_name("restored-formats.conf")
        self.assertIn("location ^~ /json/ {", managed.read_text())
        self.assertIn("proxy_pass http://127.0.0.1:2095/json/;", managed.read_text())
        backups = list(self.base.glob("pre-json-route-migration-*/json-custom-path.conf"))
        self.assertEqual(len(backups), 1)
        self.assertTrue(backups[0].is_file())
        run.assert_called_with("systemctl", "reload", "nginx")

    def test_https_url_validation_rejects_unsafe_urls_but_accepts_foreign_domains(self):
        foreign_url = {"subURI": "https://kolbe1.ir:443/sub/"}
        self.assertEqual(
            restore.public_path(
                foreign_url, "subURI", "/sub/", "example.org",
                allow_foreign_domain=True,
            ),
            "/sub/",
        )
        with self.assertRaises(restore.RestoreError):
            restore.public_path(foreign_url, "subURI", "/sub/", "example.org")
        invalid_urls = (
            "http://kolbe1.ir/sub/",
            "https://kolbe1.ir:8443/sub/",
            "https://user:pass@kolbe1.ir/sub/",
            "https://kolbe1.ir/sub/?token=leak",
            "https://kolbe1.ir/sub/#fragment",
            "https://kolbe1.ir:invalid/sub/",
            "https://bad host/sub/",
        )
        for value in invalid_urls:
            with self.subTest(value=value), self.assertRaises(restore.RestoreError):
                restore.public_path({"subURI": value}, "subURI", "/sub/", "example.org", allow_foreign_domain=True)
        with self.assertRaises(restore.RestoreError):
            restore.render_subscriptions([("subURI", "/12345/xhttp/", "/sub/")], "/panel/", 2095)


if __name__ == "__main__":
    unittest.main()
