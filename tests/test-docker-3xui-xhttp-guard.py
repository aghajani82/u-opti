#!/usr/bin/env python3
"""Offline tests for KH's explicit XHTTP port/path allowlist."""
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

target = Path(__file__).resolve().parents[1] / "modules/docker-3xui-xhttp-guard.py"
spec = importlib.util.spec_from_file_location("guard", target)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class GuardTests(unittest.TestCase):
    def db(self, root, rows):
        path = Path(root) / "x-ui.db"
        with sqlite3.connect(path) as cx:
            cx.execute("CREATE TABLE inbounds (enable INTEGER, port INTEGER, listen TEXT, "
                       "protocol TEXT, stream_settings TEXT)")
            cx.executemany("INSERT INTO inbounds VALUES (?,?,?,?,?)", rows)
        return path

    def inbound(self, port=45121, path="/45121/a/", listen="127.0.0.1",
                enable=1, network="xhttp", security="none"):
        settings_key = "xhttpSettings" if network == "xhttp" else "wsSettings"
        return (enable, port, listen, "vless",
                json.dumps({"network":network, "security":security,
                            settings_key:{"path":path}}))

    def listener(self, port, address="127.0.0.1"):
        return f'LISTEN 0 4096 {address}:{port} 0.0.0.0:* users:(("xray",pid=1,fd=5))\n'

    def test_dynamic_port_and_path_are_unrestricted_by_fixed_number(self):
        with tempfile.TemporaryDirectory() as directory:
            db = self.db(directory, [self.inbound(), self.inbound(45234, "/45234/web/test")])
            allowed = guard.validate_inbounds(db, {2053}, self.listener(45121)+self.listener(45234))
            self.assertEqual(allowed, {"/45121/a":45121, "/45234/web/test":45234})
            conf = guard.render(allowed)
            self.assertIn("location = /45121/a {", conf)
            self.assertIn("location ^~ /45234/web/test/ {", conf)
            self.assertNotIn("$fwdport", conf)

    def test_public_and_reserved_and_cross_port_paths_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = [(self.inbound(listen="0.0.0.0"),self.listener(45121)),
                     (self.inbound(),self.listener(45121,"0.0.0.0")),
                     (self.inbound(2053,"/2053/a"),self.listener(2053)),
                     (self.inbound(path="/45122/wrong"),self.listener(45121)),
                     (self.inbound(security="tls"),self.listener(45121))]
            for item, listener in cases:
                db = self.db(directory,[item])
                with self.assertRaises(guard.Hold):
                    guard.validate_inbounds(db, {2053}, listener)
                db.unlink()

    def test_disabled_inbounds_never_published(self):
        with tempfile.TemporaryDirectory() as directory:
            db = self.db(directory,[self.inbound(enable=0)])
            self.assertEqual(guard.validate_inbounds(db,set(),""), {})


    def test_dynamic_ws_routes_require_loopback_and_render_upgrade_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            db = self.db(directory, [
                self.inbound(50654, "/50654/blog", network="ws"),
                self.inbound(50655, "/50655/chat", network="ws"),
            ])
            allowed = guard.validate_ws_inbounds(
                db, {2053}, self.listener(50654) + self.listener(50655)
            )
            self.assertEqual(allowed, {"/50654/blog": 50654, "/50655/chat": 50655})
            conf = guard.render({}, allowed)
            self.assertIn("location = /50654/blog {", conf)
            self.assertIn("location ^~ /50654/blog/ {", conf)
            self.assertIn("proxy_pass http://127.0.0.1:50654;", conf)
            self.assertIn("proxy_set_header Upgrade $http_upgrade;", conf)
            self.assertIn('proxy_set_header Connection "upgrade";', conf)
            self.assertIn("proxy_http_version 1.1;", conf)
            self.assertNotIn("$fwdport", conf)

    def test_ws_routes_reject_public_binding_reserved_port_and_bad_path(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = [
                (self.inbound(50654, "/50654/blog", listen="0.0.0.0", network="ws"),
                 self.listener(50654)),
                (self.inbound(50654, "/50654/blog", network="ws"),
                 self.listener(50654, "0.0.0.0")),
                (self.inbound(2053, "/2053/blog", network="ws"), self.listener(2053)),
                (self.inbound(50654, "/50655/blog", network="ws"), self.listener(50654)),
                (self.inbound(50654, "/50654/blog", security="tls", network="ws"),
                 self.listener(50654)),
            ]
            for item, listener in cases:
                db = self.db(directory, [item])
                with self.assertRaises(guard.Hold):
                    guard.validate_ws_inbounds(db, {2053}, listener)
                db.unlink()

    def test_disabled_ws_inbounds_never_published(self):
        with tempfile.TemporaryDirectory() as directory:
            db = self.db(directory, [
                self.inbound(50654, "/50654/blog", enable=0, network="ws")
            ])
            self.assertEqual(guard.validate_ws_inbounds(db, set(), ""), {})

    def test_xhttp_and_ws_route_collisions_are_rejected(self):
        with self.assertRaises(guard.Hold):
            guard.validate_route_collisions({"/50654/a": 50654}, {"/50654/a": 50655})
        with self.assertRaises(guard.Hold):
            guard.validate_route_collisions({"/50654/a": 50654}, {"/50654/a/b": 50655})
        with self.assertRaises(guard.Hold):
            guard.validate_route_collisions({"/50654/a": 50654}, {"/50655/b": 50654})

    def test_migrate_known_vhost_only(self):
        site = """# U-OPTI-MANAGED-3XUI-NGINX
server {
    server_name kh.example.test;
    location ~ ^/(?<fwdport>[0-9]+)/(?<fwdpath>.*)$ {
        if ($content_type ~* "^application/grpc") {
            grpc_pass grpc://127.0.0.1:$fwdport;
            break;
        }
        proxy_pass http://127.0.0.1:$fwdport$is_args$args;
    }
}
"""
        updated = guard.harden(site, "kh.example.test")
        self.assertIn("location ~ ^/[0-9]+/ { return 404; }",updated)
        self.assertIn("include /etc/nginx/u-opti-3xui-xhttp-kh.example.test/*.conf;",updated)
        self.assertEqual(updated,guard.harden(updated,"kh.example.test"))
        with self.assertRaises(guard.Hold):
            guard.harden(site.replace("grpc_pass","different"),"kh.example.test")


if __name__ == "__main__":
    unittest.main()
