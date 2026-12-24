"""Black-box tests with a loopback listener and a synthetic offline frame."""
import os
import shutil
import socket
import struct
import tempfile
import unittest

from inspector import native


class NativeTests(unittest.TestCase):
    def test_local_owner(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            port = server.getsockname()[1]
            own = [r for r in native("ports") if r["Local"] == f"127.0.0.1:{port}"]
            self.assertTrue(own)
            self.assertIn(str(os.getpid()), own[0]["PID"].split(", "))
            self.assertEqual(own[0]["Scope"], "Loopback")
            self.assertNotIn(own[0], native("ports", "--external"))
            with socket.create_connection(server.getsockname()) as client:
                with server.accept()[0]:
                    records = native("connections", "--protocol", "tcp", "--port", str(port),
                                     "--destination", "127.0.0.1", "--interface", "lo")
                    self.assertTrue(any(r["Local"] == f"127.0.0.1:{client.getsockname()[1]}"
                                        for r in records))

    @unittest.skipUnless(shutil.which("tshark"), "requires tshark")
    def test_offline_metadata(self):
        frame = bytes.fromhex("0000000000010000000000020800"
                              "4500001c0001000040110000c0000201c6336402"
                              "c001c00200080000")
        with tempfile.NamedTemporaryFile() as f:
            f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            f.write(struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame)
            f.flush()
            records = native("capture", "--read", f.name, "--source", "192.0.2.1")
            self.assertEqual(records[0]["Destination"], "198.51.100.2")
            self.assertEqual(native("capture", "--read", f.name, "--source", "192.0.2.3"), [])

    def test_report(self):
        report = native("report")
        self.assertEqual(report["schema"], 1)
        for name in ("inet", "diagnostics", "security", "firewall", "containers"):
            section = report["sections"][name]
            self.assertTrue(("data" in section) ^ ("error" in section))
