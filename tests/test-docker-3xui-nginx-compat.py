#!/usr/bin/env python3
"""Regression tests for Sanaei Nginx compatibility and default-site bootstrap."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules" / "docker-3xui-nginx.sh"


def run_bash(script: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        ["bash", "-c", script],
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
    )
    return result.stdout


def make_command(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\nset -e\n" + body, encoding="utf-8")
    path.chmod(0o755)


class SanaeiNginxCompatibilityTests(unittest.TestCase):
    def test_http2_syntax_for_legacy_nginx(self) -> None:
        output = run_bash(
            f"""
            source {MODULE!s}
            docker_3xui_nginx_http2_directives_for_version 1.24.0
            docker_3xui_nginx_http2_directives_for_version 1.25.0
            """
        )
        self.assertEqual(
            output,
            ("    listen 443 ssl http2;\n"
             "    listen [::]:443 ssl http2;\n") * 2,
        )
        self.assertNotIn("http2 on;", output)

    def test_http2_syntax_for_modern_nginx(self) -> None:
        output = run_bash(
            f"""
            source {MODULE!s}
            docker_3xui_nginx_http2_directives_for_version 1.25.1
            docker_3xui_nginx_http2_directives_for_version 1.28.3
            docker_3xui_nginx_http2_directives_for_version 2.0.0
            """
        )
        self.assertEqual(
            output,
            ("    listen 443 ssl;\n"
             "    listen [::]:443 ssl;\n"
             "    http2 on;\n") * 3,
        )

    def test_unknown_nginx_version_uses_legacy_compatible_syntax(self) -> None:
        output = run_bash(
            f"""
            source {MODULE!s}
            docker_3xui_nginx_http2_directives_for_version unknown
            """
        )
        self.assertIn("listen 443 ssl http2;", output)
        self.assertNotIn("http2 on;", output)

    def test_runtime_version_detection_uses_installed_nginx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "nginx"
            make_command(
                stub,
                """
                if [[ "$1" == "-v" ]]; then
                    echo 'nginx version: nginx/1.24.0 (Ubuntu)' >&2
                    exit 0
                fi
                exit 0
                """,
            )
            env = os.environ.copy()
            env["PATH"] = f"{tmp}:{env['PATH']}"
            output = run_bash(
                f"source {MODULE!s}; docker_3xui_nginx_http2_directives",
                env,
            )
        self.assertIn("listen 443 ssl http2;", output)
        self.assertNotIn("http2 on;", output)

    def test_default_site_is_created_only_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "new-site"
            run_bash(
                f"""
                source {MODULE!s}
                docker_3xui_nginx_ensure_default_site {root!s}
                """
            )
            index = root / "index.html"
            self.assertTrue(index.is_file())
            self.assertIn("<title>Welcome</title>", index.read_text(encoding="utf-8"))
            self.assertEqual(index.stat().st_mode & 0o777, 0o644)

            custom_root = Path(tmp) / "custom-site"
            custom_root.mkdir()
            custom_index = custom_root / "index.html"
            custom_index.write_text("custom site", encoding="utf-8")
            run_bash(
                f"""
                source {MODULE!s}
                docker_3xui_nginx_ensure_default_site {custom_root!s}
                """
            )
            self.assertEqual(custom_index.read_text(encoding="utf-8"), "custom site")

    def test_standard_site_writer_renders_legacy_and_modern_http2(self) -> None:
        for version, expected, unexpected in (
            ("1.24.0", "listen 443 ssl http2;", "http2 on;"),
            ("1.28.3", "http2 on;", "listen 443 ssl http2;"),
        ):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                bin_dir = tmp_path / "bin"
                bin_dir.mkdir()
                make_command(
                    bin_dir / "nginx",
                    """
                    if [[ "$1" == "-v" ]]; then
                        echo "nginx version: nginx/\${FAKE_NGINX_VERSION}" >&2
                        exit 0
                    fi
                    if [[ "$1" == "-t" || "$1" == "-T" ]]; then
                        exit 0
                    fi
                    exit 0
                    """,
                )
                make_command(bin_dir / "systemctl", "exit 0\n")

                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{bin_dir}:{env['PATH']}",
                        "FAKE_NGINX_VERSION": version,
                        "TEST_ROOT": str(tmp_path),
                    }
                )
                run_bash(
                    f"""
                    source {MODULE!s}
                    mkdir -p "$TEST_ROOT/sites-available"
                    DOCKER_3XUI_NGINX_DEFAULT_ROOT="$TEST_ROOT/www"
                    DOCKER_3XUI_NGINX_SITES_AVAILABLE="$TEST_ROOT/sites-available"
                    DOCKER_3XUI_NGINX_SITES_ENABLED="$TEST_ROOT/sites-enabled"
                    DOCKER_3XUI_NGINX_DOMAIN="example.test"
                    DOCKER_3XUI_NGINX_PANEL_PORT="2053"
                    DOCKER_3XUI_NGINX_SUB_PORT="2095"
                    DOCKER_3XUI_NGINX_WEB_BASE_PATH="/panel/"
                    docker_3xui_nginx_write_site
                    """,
                    env,
                )

                site = tmp_path / "sites-available" / "3xui-example.test"
                text = site.read_text(encoding="utf-8")
                self.assertIn(expected, text)
                self.assertNotIn(unexpected, text)
                self.assertTrue((tmp_path / "www" / "index.html").is_file())
                self.assertTrue(
                    (tmp_path / "sites-enabled" / "3xui-example.test").is_symlink()
                )

    def test_every_https_vhost_uses_shared_http2_renderer(self) -> None:
        source = MODULE.read_text(encoding="utf-8")
        self.assertEqual(source.count("$(docker_3xui_nginx_http2_directives)"), 4)
        self.assertEqual(source.count("http2 on;"), 1)  # helper output only
        self.assertGreaterEqual(
            source.count("docker_3xui_nginx_ensure_default_site || return 1"),
            2,
        )
        self.assertIn(
            "if ! docker_3xui_nginx_ensure_default_site;",
            source,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
