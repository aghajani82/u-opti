#!/usr/bin/env python3
"""Offline regression tests for U-OPTI SSH tunnel-only user policy."""
from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules" / "ssh-tunnel-users.sh"


def run_bash(script: str, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        ["bash", "-c", script],
        cwd=ROOT,
        env=env or os.environ.copy(),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
        timeout=15,
    )
    return result.stdout


class SSHTunnelUsersTests(unittest.TestCase):
    def test_sshd_policy_is_forwarding_only_for_active_and_disabled_users(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            users = Path(temp) / "users"
            users.mkdir()
            (users / "alpha.state").write_text("1000 active\n")
            (users / "beta.state").write_text("1001 disabled\n")
            output = run_bash(
                f"source {shlex.quote(str(MODULE))}; "
                f"SSH_TUNNEL_USERS_DIR={shlex.quote(str(users))}; "
                "ssh_tunnel_users_render_sshd_config"
            )

        self.assertIn("Match User alpha", output)
        self.assertIn("Match User beta", output)
        self.assertIn("PasswordAuthentication yes", output)
        self.assertIn("PubkeyAuthentication no", output)
        self.assertIn("AllowTcpForwarding local", output)
        self.assertIn("MaxSessions 0", output)
        self.assertIn("PermitTTY no", output)
        self.assertIn("X11Forwarding no", output)
        self.assertIn("AllowAgentForwarding no", output)
        self.assertIn("AllowStreamLocalForwarding no", output)
        self.assertIn("PermitTunnel no", output)
        self.assertIn("\nMatch all\n# END U-OPTI MANAGED SSH TUNNEL USERS", output)
        self.assertNotIn("ForceCommand", output)
        self.assertNotIn("PermitUserEnvironment", output)

        # Only OpenSSH directives permitted in a Match block may be emitted.
        allowed_match_directives = {
            "PasswordAuthentication",
            "PubkeyAuthentication",
            "KbdInteractiveAuthentication",
            "GSSAPIAuthentication",
            "HostbasedAuthentication",
            "PermitEmptyPasswords",
            "AllowTcpForwarding",
            "PermitOpen",
            "GatewayPorts",
            "MaxSessions",
            "PermitTTY",
            "X11Forwarding",
            "AllowAgentForwarding",
            "AllowStreamLocalForwarding",
            "PermitTunnel",
            "PermitUserRC",
        }
        in_user_match = False
        emitted_match_directives = set()
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("match "):
                in_user_match = stripped.lower() != "match all"
            elif in_user_match and stripped and not stripped.startswith("#"):
                emitted_match_directives.add(stripped.split()[0])
        self.assertTrue(emitted_match_directives)
        self.assertLessEqual(
            emitted_match_directives,
            allowed_match_directives,
            f"Unsupported directive in Match block: "
            f"{emitted_match_directives - allowed_match_directives}",
        )

    def test_ufw_owner_rules_allow_resolver_then_block_private_and_local_routes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            users = root / "users"
            users.mkdir()
            (users / "aghajani82.state").write_text("1000 active\n")

            bin_dir = root / "bin"
            bin_dir.mkdir()
            ip_stub = bin_dir / "ip"
            ip_stub.write_text(
                "#!/bin/sh\n"
                'case "$*" in\n'
                '  "-4 route show table local") echo "local 91.107.147.237 dev eth0 proto kernel scope host src 91.107.147.237" ;;\n'
                '  "-4 route show table main proto kernel scope link") echo "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1" ;;\n'
                '  "-6 route show table local") echo "local 2a01:4f8:1c1b:12ec::1 dev eth0 proto kernel metric 0" ;;\n'
                '  "-6 route show table main proto kernel scope link") echo "2a01:4f8:1c1b:12ec::/64 dev eth0 proto kernel metric 256" ;;\n'
                '  "-T") echo "port 5055" ;;\n'
                "esac\n"
            )
            ip_stub.chmod(0o755)
            sshd_stub = bin_dir / "sshd"
            sshd_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "-T" ]; then echo "port 5055"; fi\n'
            )
            sshd_stub.chmod(0o755)
            resolver = root / "resolv.conf"
            resolver.write_text(
                "nameserver 127.0.0.53\n"
                "nameserver 127.0.0.53\n"
                "nameserver 127.0.0.54\n"
                "nameserver 1.1.1.1\n"
                "nameserver 1.1.1.1\n"
                "nameserver 2606:4700:4700::1111\n"
                "nameserver 2606:4700:4700::1111\n"
            )

            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
            script = (
                f"source {shlex.quote(str(MODULE))}; "
                f"SSH_TUNNEL_USERS_DIR={shlex.quote(str(users))}; "
                f"SSH_TUNNEL_RESOLV_CONF={shlex.quote(str(resolver))}; "
                "echo IPV4; ssh_tunnel_users_render_ufw4_block; "
                "echo IPV6; ssh_tunnel_users_render_ufw6_block"
            )
            output = run_bash(script, env)

        ipv4 = output.split("IPV4\n", 1)[1].split("IPV6\n", 1)[0]
        ipv6 = output.split("IPV6\n", 1)[1]
        dns_rule = "-m owner --uid-owner 1000 -p udp -d 127.0.0.53/32 --dport 53 -j ACCEPT"
        dns_tcp_rule = "-m owner --uid-owner 1000 -p tcp -d 127.0.0.53/32 --dport 53 -j ACCEPT"
        dns_ipv6_rule = "-m owner --uid-owner 1000 -p udp -d 2606:4700:4700::1111 --dport 53 -j ACCEPT"
        dns_ipv6_tcp_rule = "-m owner --uid-owner 1000 -p tcp -d 2606:4700:4700::1111 --dport 53 -j ACCEPT"
        loopback_drop = "-m owner --uid-owner 1000 -d 127.0.0.0/8 -j DROP"
        self.assertIn("--sport 5055 -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipv4)
        self.assertIn("--sport 5055 -m conntrack --ctstate ESTABLISHED -j ACCEPT", ipv6)
        self.assertEqual(ipv4.count(dns_rule), 1)
        self.assertEqual(ipv4.count(dns_tcp_rule), 1)
        self.assertEqual(
            ipv4.count("-m owner --uid-owner 1000 -p udp -d 127.0.0.54/32 --dport 53 -j ACCEPT"),
            1,
        )
        self.assertEqual(
            ipv4.count("-m owner --uid-owner 1000 -p udp -d 1.1.1.1/32 --dport 53 -j ACCEPT"),
            1,
        )
        self.assertEqual(ipv6.count(dns_ipv6_rule), 1)
        self.assertEqual(ipv6.count(dns_ipv6_tcp_rule), 1)
        self.assertIn(loopback_drop, ipv4)
        self.assertLess(ipv4.index(dns_rule), ipv4.index(loopback_drop))
        self.assertIn("-d 10.0.0.0/8 -j DROP", ipv4)
        self.assertIn("-d 172.17.0.0/16 -j DROP", ipv4)
        self.assertIn("-d 91.107.147.237/32 -j DROP", ipv4)
        self.assertIn("-d fc00::/7 -j DROP", ipv6)
        self.assertIn("-d fe80::/10 -j DROP", ipv6)
        self.assertIn("-d 2a01:4f8:1c1b:12ec::/64 -j DROP", ipv6)

    def test_marker_replacement_is_idempotent_and_precedes_loopback_accept(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "before.rules"
            block = root / "block"
            first = root / "first.rules"
            second = root / "second.rules"
            begin = "# BEGIN MANAGED"
            end = "# END MANAGED"
            anchor = "-A ufw-before-output -o lo -j ACCEPT"
            source.write_text("*filter\n:ufw-before-output - [0:0]\n" + anchor + "\nCOMMIT\n")
            block.write_text(begin + "\n-A ufw-before-output -m owner --uid-owner 1000 -d 10.0.0.0/8 -j DROP\n" + end + "\n")
            run_bash(
                f"source {shlex.quote(str(MODULE))}; "
                f"ssh_tunnel_users_replace_marker_block {shlex.quote(str(source))} "
                f"{shlex.quote(str(block))} {shlex.quote(str(first))} "
                f"{shlex.quote(begin)} {shlex.quote(end)} {shlex.quote(anchor)}"
            )
            run_bash(
                f"source {shlex.quote(str(MODULE))}; "
                f"ssh_tunnel_users_replace_marker_block {shlex.quote(str(first))} "
                f"{shlex.quote(str(block))} {shlex.quote(str(second))} "
                f"{shlex.quote(begin)} {shlex.quote(end)} {shlex.quote(anchor)}"
            )
            result = second.read_text()

        self.assertEqual(result.count(begin), 1)
        self.assertEqual(result.count(end), 1)
        self.assertLess(result.index(begin), result.index(anchor))
        self.assertIn("-m owner --uid-owner 1000", result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
