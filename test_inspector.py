import http.client
import json
import threading
import unittest
from unittest.mock import patch

import inspector as app


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.server.authority = f"127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, path, key=app.KEY, host=None):
        conn = http.client.HTTPConnection(self.server.authority, timeout=5)
        conn.request("GET", path, headers={"Host": host or self.server.authority,
                                          "Authorization": f"Bearer {key}"})
        response = conn.getresponse()
        body = response.read()
        conn.close()
        return response.status, body

    def test_access(self):
        for name in app.SOURCES:
            self.assertEqual(self.request("/api/" + name, "invalid")[0], 401)
        self.assertEqual(self.request("/api/inet", host="example.org")[0], 403)
        self.assertEqual(self.request("/inspector.py")[0], 404)
        self.assertEqual(self.request("/api/../inet")[0], 404)

    def test_counters(self):
        status, body = self.request("/api/traffic")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["data"]), 3)

    def test_denied_is_not_empty(self):
        with patch.dict(app.CACHE, clear=True), patch("inspector.native", side_effect=RuntimeError("Access denied")):
            self.assertEqual(app.collect("firewall"), {"error": "Access denied"})

    def test_native_contract(self):
        for name in ["inet", "interfaces", "routes", "diagnose", "security", "topology"]:
            with self.subTest(name=name):
                status, body = self.request("/api/" + name)
                self.assertEqual(status, 200)
                self.assertIsInstance(json.loads(body)["data"], list)
