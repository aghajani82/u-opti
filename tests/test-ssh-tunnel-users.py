#!/usr/bin/env python3
"""Offline regression tests for SSH tunnel-only user policy rendering."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules" / "ssh-tunnel-users.sh"


def run_bash(script: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", script, "test-shell", *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=check,
        timeout=15,
    )


class TunnelOnlyUserTests(unittest.TestCase):
    def test_module_is_sourced_without_side_effects_and_validates_usernames(self) -> None:
        result = run_bash(
            'source "$1"; '
            'ssh_tunnel_valid_username tunnel_1 && '
            '! ssh_tunnel_valid_username root && '
            '! ssh_tunnel_valid_username "bad,user" && '
            '! ssh_tunnel_valid_username "../escape" && '
            '! ssh_tunnel_valid_username "UpperCase"',
            str(MODULE),
        )
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_ssh_policy_is_password_only_and_forwarding_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            registry = Path(temp) / "users"
            registry.write_text(
                "tunnel_a|1001|created|/usr/sbin/nologin\\n"
                "tunnel_b|1002|created|/usr/sbin/nologin\\n",
                encoding="utf-8",
            )
            result = run_bash(
                'source "$1"; ssh_tunnel_render_sshd "$2"',
                str(MODULE), str(registry),
            )
        text = result.stdout
        self.assertIn("Match User tunnel_a,tunnel_b", text)
        self.assertIn("PasswordAuthentication yes", text)
        self.assertIn("AuthenticationMethods password", text)
        self.assertIn("PubkeyAuthentication no", text)
        self.assertIn("MaxSessions 0", text)
        self.assertIn("AllowTcpForwarding local", text)
        self.assertIn("PermitTTY no", text)
        self.assertIn("X11Forwarding no", text)
        self.assertIn("AllowAgentForwarding no", text)
        self.assertIn("AllowStreamLocalForwarding no", text)
        self.assertIn("PermitTunnel no", text)
        self.assertIn("PermitUserRC no", text)
        self.assertIn("PermitOpen any", text)
        self.assertTrue(text.rstrip().endswith("Match All\n" + "# END U-OPTI MANAGED SSH TUNNEL USERS"))

    def test_ipv4_egress_rules_allow_only_configured_dns_then_reject_local_private(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            registry = Path(temp) / "users"
            resolvers = Path(temp) / "resolvers"
            registry.write_text("tunnel_a|1001|created|/usr/sbin/nologin\n", encoding="utf-8")
            resolvers.write_text("4|127.0.0.53\n", encoding="utf-8")
            result = run_bash(
                'source "$1"; ssh_tunnel_render_ufw 4 "$2" "$3"',
                str(MODULE), str(registry), str(resolvers),
            )
        rules = result.stdout.splitlines()
        dns_allow = "-A ufw-before-output -m owner --uid-owner 1001 -d 127.0.0.53/32 -p udp --dport 53 -j ACCEPT"
        dns_deny = "-A ufw-before-output -m owner --uid-owner 1001 -p udp --dport 53 -j REJECT"
        local_deny = "-A ufw-before-output -m owner --uid-owner 1001 -m addrtype --dst-type LOCAL -j REJECT"
        private_deny = "-A ufw-before-output -m owner --uid-owner 1001 -d 10.0.0.0/8 -j REJECT"
        self.assertIn(dns_allow, rules)
        self.assertIn(dns_deny, rules)
        self.assertIn(local_deny, rules)
        self.assertIn(private_deny, rules)
        self.assertLess(rules.index(dns_allow), rules.index(local_deny))
        self.assertLess(rules.index(local_deny), rules.index(private_deny))

    def test_ipv6_egress_rules_include_dns_local_and_private_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            registry = Path(temp) / "users"
            resolvers = Path(temp) / "resolvers"
            registry.write_text("tunnel_a|1001|created|/usr/sbin/nologin\n", encoding="utf-8")
            resolvers.write_text("6|2001:4860:4860::8888\n", encoding="utf-8")
            result = run_bash(
                'source "$1"; ssh_tunnel_render_ufw 6 "$2" "$3"',
                str(MODULE), str(registry), str(resolvers),
            )
        rules = result.stdout.splitlines()
        self.assertIn(
            "-A ufw6-before-output -m owner --uid-owner 1001 -d 2001:4860:4860::8888/128 -p udp --dport 53 -j ACCEPT",
            rules,
        )
        self.assertIn(
            "-A ufw6-before-output -m owner --uid-owner 1001 -m addrtype --dst-type LOCAL -j REJECT",
            rules,
        )
        self.assertIn(
            "-A ufw6-before-output -m owner --uid-owner 1001 -d fc00::/7 -j REJECT",
            rules,
        )

    def test_ufw_marker_block_is_inserted_before_loopback_and_established_accepts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / "before.rules"
            block = Path(temp) / "block.rules"
            out = Path(temp) / "candidate.rules"
            base.write_text(
                "*filter\n"
                ":ufw-before-output - [0:0]\n"
                "-A ufw-before-output -o lo -j ACCEPT\n"
                "-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
                "COMMIT\n",
                encoding="utf-8",
            )
            block.write_text(
                "-A ufw-before-output -m owner --uid-owner 1001 -j REJECT\n",
                encoding="utf-8",
            )
            command = (
                'source "$1"; ssh_tunnel_replace_block "$2" '
                '":ufw-before-output - [0:0]" '
                '"# BEGIN U-OPTI SSH TUNNEL USER EGRESS" '
                '"# END U-OPTI SSH TUNNEL USER EGRESS" "$3" "$4"'
            )
            run_bash(command, str(MODULE), str(base), str(block), str(out))
            first = out.read_text(encoding="utf-8")
            self.assertLess(
                first.index("# BEGIN U-OPTI SSH TUNNEL USER EGRESS"),
                first.index("-A ufw-before-output -o lo -j ACCEPT"),
            )
            self.assertLess(
                first.index("-A ufw-before-output -m owner --uid-owner 1001 -j REJECT"),
                first.index("-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
            )
            run_bash(command, str(MODULE), str(out), str(block), str(out))
            second = out.read_text(encoding="utf-8")
            self.assertEqual(second.count("# BEGIN U-OPTI SSH TUNNEL USER EGRESS"), 1)
            self.assertEqual(second.count("# END U-OPTI SSH TUNNEL USER EGRESS"), 1)

    def test_malformed_ufw_markers_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / "before.rules"
            block = Path(temp) / "block.rules"
            out = Path(temp) / "candidate.rules"
            base.write_text(
                "*filter\n:ufw-before-output - [0:0]\n"
                "# BEGIN U-OPTI SSH TUNNEL USER EGRESS\nCOMMIT\n",
                encoding="utf-8",
            )
            block.write_text("-A ufw-before-output -j REJECT\n", encoding="utf-8")
            command = (
                'source "$1"; ssh_tunnel_replace_block "$2" '
                '":ufw-before-output - [0:0]" '
                '"# BEGIN U-OPTI SSH TUNNEL USER EGRESS" '
                '"# END U-OPTI SSH TUNNEL USER EGRESS" "$3" "$4"'
            )
            result = run_bash(command, str(MODULE), str(base), str(block), str(out), check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("managed markers duplicated or malformed", result.stdout)

    def test_menu_installer_and_updater_include_the_module(self) -> None:
        ssh = (ROOT / "modules" / "ssh.sh").read_text(encoding="utf-8")
        main = (ROOT / "u-opti").read_text(encoding="utf-8")
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('echo "4) SSH Tunnel-Only User Management"', ssh)
        self.assertIn("ssh_tunnel_users_menu", ssh)
        self.assertIn('source "$MODULES_PATH/ssh-tunnel-users.sh"', main)
        self.assertIn('"ssh-tunnel-users.sh"', main)
        self.assertIn('"ssh-tunnel-users.sh"', installer)
        self.assertIn('"$FILE" != "ssh-tunnel-users.sh"', main)

    def test_policy_is_scoped_to_uid_and_does_not_change_root_or_disable_ufw(self) -> None:
        source = MODULE.read_text(encoding="utf-8")
        self.assertIn("iptables -C ufw-before-output -m owner --uid-owner", source)
        self.assertIn("ip6tables -C ufw6-before-output -m owner --uid-owner", source)
        self.assertIn("ssh_tunnel_root_snapshot", source)
        self.assertIn("ufw --dry-run reload", source)
        self.assertNotIn("ufw disable", source)
        self.assertNotIn("flush ruleset", source)
        self.assertNotIn("usermod -aG sudo", source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
