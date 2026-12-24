"""Exercise the exact release installer without changing the user's account."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class Installer(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name) / "test home"
        self.home.mkdir()
        self.bin = self.home / ".local/bin/uni"
        self.env = {"PATH":"/usr/bin:/bin", "HOME":str(self.home), "SHELL":"/bin/bash"}
        self.package = Path("dist/uni-install.sh").read_bytes()

    def install(self, script=None, success=True, args=()):
        proc = subprocess.run(["sh", "-s", "--", *args], input=script or self.package,
                              cwd=self.home, env=self.env, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode == 0, success, proc.stderr.decode()[:500])

    def test_install_and_upgrade(self):
        self.install()
        self.assertFalse((self.home/".bashrc").exists())
        self.assertTrue((self.home/".local/share/applications/uni.desktop").exists())
        self.assertTrue((self.home/".local/share/uni/LICENSE").exists())
        result = subprocess.check_output([self.bin,"cli"], env=self.env, cwd=self.home)
        self.assertIn(b"Host checks", result)
        original = self.bin.read_bytes()
        for _ in range(2):
            self.install(args=["--add-path"])
        self.assertEqual((self.home/".bashrc").read_text().count("# UNI user commands"),1)
        self.assertEqual(subprocess.check_output(["bash","-c",'. "$HOME/.bashrc"; uni --version'],env=self.env).split()[0],b"uni")
        self.assertEqual(self.bin.read_bytes(),original)
        self.install(self.package[:len(self.package)//2],success=False)
        digest = hashlib.sha256(original).hexdigest().encode()
        self.assertIn(digest,self.package)
        self.install(self.package.replace(digest,b"0"*64),success=False)
        self.assertEqual(self.bin.read_bytes(),original)

    @unittest.skipIf(os.geteuid()==0,"Run installer tests as a regular user")
    def test_system_requires_root(self):
        self.install(args=["--system"],success=False)
        self.install(args=["--system","--add-path"],success=False)
        self.assertFalse(self.bin.exists())

    def test_system_layout_in_staging_directory(self):
        # Exercise the file layout under our own UID. The shipped installer has
        # no environment option to change its privileged destination or UID.
        with tempfile.TemporaryDirectory() as directory:
            prefix=Path(directory)/"usr/local"
            prefix.mkdir(parents=True)
            uid=str(os.geteuid()).encode()
            script=self.package.replace(b"/usr/local",str(prefix).encode())
            script=script.replace(b'"$(id -u)" = 0',b'"$(id -u)" = '+uid)
            for name in (b"dir",b"item"):
                check=b'"$(stat -c %u "$'+name+b'")" = '
                script=script.replace(check+b"0",check+uid)
            self.env["XDG_DATA_HOME"]=str(self.home/"unexpected")
            self.install(script,args=["--system"])
            exe=prefix/"bin/uni"
            self.assertEqual(exe.stat().st_mode & 0o7777,0o755)
            self.assertIn(str(exe),(prefix/"share/applications/uni.desktop").read_text())
            self.assertTrue((prefix/"share/uni/LICENSE").is_file())
            self.assertFalse((self.home/"unexpected").exists())
            self.assertFalse(self.bin.exists())
            self.assertIn(b"Host checks",subprocess.check_output([exe,"cli"]))
            (prefix/"bin").chmod(0o777)
            self.install(script,args=["--system"],success=False)

    def test_conflict(self):
        self.bin.parent.mkdir(parents=True)
        self.bin.write_text("other application")
        self.install(success=False)
        self.assertEqual(self.bin.read_text(),"other application")

    def test_unknown_architecture(self):
        mock = self.home/"uname"
        mock.write_text('#!/bin/sh\nif [ "$1" = -m ]; then echo unknown; else echo Linux; fi\n')
        mock.chmod(0o755)
        self.env["PATH"]=str(self.home)+":"+self.env["PATH"]
        self.install(success=False)
        self.assertFalse(self.bin.exists())


if __name__=="__main__":
    unittest.main()
