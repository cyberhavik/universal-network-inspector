"""Check the copied Rust executable with no checkout or Python assets beside it."""
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import time
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit

from inspector import binary


class ServerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.exe = Path(directory.name) / "uni"
        shutil.copy2(binary(), self.exe)
        runtime=self.exe.parent/"session"
        runtime.mkdir(mode=0o700)
        self.env=dict(os.environ,XDG_RUNTIME_DIR=str(runtime))

    def test_summary(self):
        self.assertIn("Host checks", subprocess.check_output([self.exe], text=True))
        records = subprocess.check_output([self.exe, "cli", "--format", "json"], text=True)
        self.assertIn("established_tcp", json.loads(records))

    def test_html(self):
        doc = subprocess.check_output([self.exe, "report", "--format", "html"], text=True)
        self.assertTrue(doc.startswith("<!doctype html>"))
        self.assertIn("Inspection details", doc)
        self.assertNotIn("<script", doc.lower())
        self.assertIn("OFFLINE SNAPSHOT", doc)

    @unittest.skipIf(os.geteuid() == 0, "Dashboard refuses root")
    def test_busy_port(self):
        with socket.socket() as existing:
            existing.bind(("127.0.0.1", 0))
            existing.listen()
            port = existing.getsockname()[1]
            cmd = [self.exe, "serve", "--port", str(port)]
            strict = subprocess.run([*cmd, "--strict-port"], env=self.env, text=True,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn(f"Cannot listen on 127.0.0.1:{port}", strict.stderr)
            with subprocess.Popen(cmd, env=self.env, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                try:
                    url = urlsplit(proc.stdout.readline().strip().split()[-1])
                    self.assertEqual(url.hostname, "127.0.0.1")
                    self.assertNotEqual(port, url.port)
                    self.assertIn(url.netloc, proc.stderr.readline())
                    output = "".join(proc.stdout.readline() for _ in range(3))
                    self.assertIn(f"-L {url.netloc}:{url.netloc}", output)
                    status = subprocess.check_output([self.exe, "status"], env=self.env, text=True)
                    self.assertIn(url.netloc, status)
                    with socket.create_connection(existing.getsockname(), timeout=2):
                        existing.accept()[0].close()
                finally:
                    proc.terminate()

    @unittest.skipIf(os.geteuid() == 0, "Dashboard refuses root")
    def test_serve(self):
        with subprocess.Popen([self.exe, "serve", "--ssh-target", "ops@test"],
                              cwd=self.exe.parent, env=self.env, text=True, stdout=subprocess.PIPE) as proc:
            try:
                url = urlsplit(proc.stdout.readline().strip().split()[-1])
                self.assertEqual(url.hostname, "127.0.0.1")
                self.assertTrue(url.fragment)
                output = "".join(proc.stdout.readline() for _ in range(3))
                self.assertIn(f"-L {url.netloc}:{url.netloc} ops@test", output)
                client = http.client.HTTPConnection(url.netloc, timeout=6)
                self.addCleanup(client.close)

                def get(path, headers=None):
                    client.request("GET", path, headers=headers or {})
                    result = client.getresponse()
                    return result.status, result.read()

                self.assertEqual(get("/")[0], 200)
                self.assertEqual(get("/api/inet")[0], 401)
                self.assertEqual(get("/api/inet", {"Authorization": "Bearer wrong"})[0], 401)
                self.assertEqual(get("/", {"Host": "example.org"})[0], 403)
                headers = {"Authorization": "Bearer " + url.fragment}
                self.assertEqual(get("/api/other", headers)[0], 404)
                status, body = get("/api/traffic", headers)
                self.assertEqual(status, 200)
                self.assertEqual(len(json.loads(body)["data"]), 3)
            finally:
                proc.terminate()

    @unittest.skipIf(os.geteuid() == 0, "Dashboard refuses root")
    def test_background_lifecycle(self):
        runtime = self.exe.parent / "runtime"
        runtime.mkdir(mode=0o700)
        env = dict(os.environ, XDG_RUNTIME_DIR=str(runtime))

        def run(*args):
            return subprocess.check_output([self.exe, *args], text=True, env=env, timeout=6)

        try:
            run("gui", "--limited", "--no-browser")
            original = run("url")
            run("start", "--limited", "--no-browser")
            self.assertEqual(original, run("url"))
            url = urlsplit(original.strip())
            client = http.client.HTTPConnection(url.netloc, timeout=4)
            self.addCleanup(client.close)
            headers = {"Authorization": "Bearer " + url.fragment}
            for method, auth, expected in [("POST", {}, 401), ("GET", headers, 405),
                                            ("POST", headers, 200)]:
                client.request(method, "/api/stop", headers=auth)
                response = client.getresponse()
                response.read()
                self.assertEqual(response.status, expected)
            client.close()
            for _ in range(40):
                if "stopped" in run("status"):
                    break
                time.sleep(0.05)
            self.assertIn("stopped", run("status"))
            run("start", "--limited", "--no-browser")
            self.assertIn("stopped", run("stop"))
        finally:
            run("stop")

    @unittest.skipIf(os.geteuid() == 0, "Dashboard refuses root")
    def test_prior_owner_is_historical(self):
        def run(*args):
            return subprocess.check_output([self.exe, *args], env=self.env, text=True, timeout=6)

        try:
            run("start", "--no-browser", "--limited")
            url = urlsplit(run("url").strip())
            web = http.client.HTTPConnection(url.netloc, timeout=6)
            self.addCleanup(web.close)

            def lookup(endpoint):
                web.request("GET", "/api/inet", headers={"Authorization": "Bearer " + url.fragment})
                data = json.loads(web.getresponse().read())["data"]
                return next(row for row in data if row["Local"] == endpoint)

            with socket.socket() as server:
                server.bind(("127.0.0.1", 0))
                server.listen()
                with socket.create_connection(server.getsockname()) as client, server.accept()[0] as peer:
                    endpoint = "127.0.0.1:" + str(client.getsockname()[1])
                    live = lookup(endpoint)
                    self.assertEqual(live["Attribution"], "Live")
                    self.assertIn(str(os.getpid()), live["PID"].split(", "))
                    self.assertTrue(live["Executable"].startswith("/"))
                    self.assertIn(str(os.geteuid()), live["Account"])
                    self.assertIn(str(os.getppid()), live["Parent"])
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(peer.recv(1), b"")
                    peer.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
                closed = lookup(endpoint)
                self.assertEqual(closed["State"], "TIME_WAIT")
                self.assertEqual(closed["Attribution"], "Prior match")
                self.assertIn(str(os.getpid()), closed["Earlier owner"])
                self.assertEqual(closed["PID"], "—")
                self.assertEqual(closed["UID"], "—")
                self.assertEqual(closed["Service / scope"], "—")
            web.close()
        finally:
            run("stop")
