#!/usr/bin/env python3
"""Offline regression tests for U-OPTI SSH authentication policy management."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules" / "ssh-access.sh"
TUNNEL_MODULE = ROOT / "modules" / "ssh-tunnel-users.sh"


def run_bash(script: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", script],
        cwd=ROOT,
        env=os.environ.copy(),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=check,
        timeout=15,
    )


class SSHAccessAuthenticationTests(unittest.TestCase):
    def test_shell_syntax(self) -> None:
        subprocess.run(["bash", "-n", str(MODULE)], check=True)

    def test_key_only_fragment_is_scoped_to_root_and_preserves_surrounding_content(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            existing = root / "00-disable-password.conf"
            output = root / "candidate.conf"
            existing.write_text(
                "# local preamble\n"
                "# BEGIN U-OPTI MANAGED ROOT SSH AUTH\n"
                "Match User root\n    PasswordAuthentication yes\n"
                "Match all\n"
                "# END U-OPTI MANAGED ROOT SSH AUTH\n"
                "# local postamble\n",
                encoding="utf-8",
            )
            script = (
                f"source {shlex.quote(str(MODULE))}; "
                f"ssh_access_build_key_only_auth_fragment "
                f"{shlex.quote(str(existing))} {shlex.quote(str(output))}"
            )
            run_bash(script)
            rendered = output.read_text(encoding="utf-8")

        self.assertIn("# local preamble", rendered)
        self.assertIn("# local postamble", rendered)
        self.assertIn("Match User root", rendered)
        self.assertIn("PasswordAuthentication no", rendered)
        self.assertIn("KbdInteractiveAuthentication no", rendered)
        self.assertIn("PubkeyAuthentication yes", rendered)
        self.assertIn("\nMatch all\n# END U-OPTI MANAGED ROOT SSH AUTH", rendered)
        self.assertNotIn("Match User tunnel", rendered)

    def test_key_only_fragment_refuses_to_overwrite_unmanaged_dropin(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            existing = root / "00-disable-password.conf"
            output = root / "candidate.conf"
            existing.write_text("PasswordAuthentication yes\n", encoding="utf-8")
            script = (
                f"source {shlex.quote(str(MODULE))}; "
                f"ssh_access_build_key_only_auth_fragment "
                f"{shlex.quote(str(existing))} {shlex.quote(str(output))}"
            )
            result = run_bash(script, check=False)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing to overwrite an unmanaged", result.stdout)

    def test_managed_block_removal_keeps_everything_outside_markers(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "sshd_config"
            output = root / "candidate"
            source.write_text(
                "PermitRootLogin prohibit-password\n"
                "# BEGIN U-OPTI MANAGED ROOT SSH AUTH\n"
                "Match User root\n    PasswordAuthentication no\n"
                "Match all\n"
                "# END U-OPTI MANAGED ROOT SSH AUTH\n"
                "Include /etc/ssh/sshd_config.d/*.conf\n",
                encoding="utf-8",
            )
            script = (
                f"source {shlex.quote(str(MODULE))}; "
                f"ssh_access_remove_managed_auth_block "
                f"{shlex.quote(str(source))} {shlex.quote(str(output))}"
            )
            run_bash(script)
            result = output.read_text(encoding="utf-8")

        self.assertIn("PermitRootLogin prohibit-password", result)
        self.assertIn("Include /etc/ssh/sshd_config.d/*.conf", result)
        self.assertNotIn("BEGIN U-OPTI MANAGED ROOT SSH AUTH", result)
        self.assertNotIn("PasswordAuthentication no", result)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is unavailable")
    def test_key_preflight_rejects_invalid_key_and_accepts_valid_key_with_authorized_keys_options(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            key_path = root / "test-key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
                check=True,
                timeout=15,
            )
            public_key = key_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
            key_type, key_blob, *_ = public_key.split()
            invalid = root / "invalid-authorized_keys"
            valid = root / "valid-authorized_keys"
            invalid.write_text("ssh-ed25519 definitely-not-a-valid-key\n", encoding="utf-8")
            valid.write_text(
                'command="echo restricted" ' + key_type + " " + key_blob + " test-key\n",
                encoding="utf-8",
            )

            invalid_script = (
                f"source {shlex.quote(str(MODULE))}; "
                f"ssh_access_has_valid_public_key {shlex.quote(str(invalid))}"
            )
            valid_script = (
                f"source {shlex.quote(str(MODULE))}; "
                f"ssh_access_has_valid_public_key {shlex.quote(str(valid))}"
            )
            invalid_result = run_bash(invalid_script, check=False)
            valid_result = run_bash(valid_script, check=False)

        self.assertNotEqual(invalid_result.returncode, 0)
        self.assertEqual(valid_result.returncode, 0)

    def test_menu_reads_effective_root_context_and_uses_early_dropin(self) -> None:
        source = MODULE.read_text(encoding="utf-8")
        self.assertIn('AUTH_CONFIG_FILE="$CONFIG_DIR/00-disable-password.conf"', source)
        self.assertIn('SSH_HOST="test"', source)
        self.assertIn('SSH_ADDR="1.2.3.4"', source)
        self.assertIn('-C "user=root,host=$SSH_HOST,addr=$SSH_ADDR"', source)
        self.assertIn('"$SSHD_PATH" -t', source)
        self.assertIn("ssh_access_has_valid_public_key", source)
        self.assertIn("ssh_auth_rollback_and_reload", source)

    def test_tunnel_user_match_file_is_not_rewritten_by_auth_menu(self) -> None:
        source = MODULE.read_text(encoding="utf-8")
        tunnel = TUNNEL_MODULE.read_text(encoding="utf-8")
        start = source.index("ssh_access_authentication_settings() {")
        end = source.index("\n\nshow_ssh_access_menu() {", start)
        auth_menu = source[start:end]

        self.assertNotIn("SSH_TUNNEL_SSHD_FILE", auth_menu)
        self.assertNotIn("ssh_tunnel_users_render_sshd_config", auth_menu)
        self.assertIn("Match User", tunnel)
        self.assertIn("PasswordAuthentication yes", tunnel)
        self.assertIn("Match all", tunnel)


if __name__ == "__main__":
    unittest.main(verbosity=2)
