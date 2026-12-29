#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of hosnext-setup with a flaky local server and a fake pntsetup.

usage: setup_test.py [BINARY]   (without BINARY it is built with clang++)
W10M_PACK names WinDroid's w10m-pack, built for this computer, to test with it as well.
"""
import hashlib, http.server, os, pathlib, shutil, signal, subprocess, sys, tempfile, threading, time, unittest

HERE = pathlib.Path(__file__).resolve().parent
DATA = os.urandom(300_000)
SHA = hashlib.sha256(DATA).hexdigest()
BINARY = None
PACKER = os.environ.get("W10M_PACK")


class Handler(http.server.BaseHTTPRequestHandler):
    ranges = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", "/drop")
            self.end_headers()
            return
        if self.path == "/https":
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/x")
            self.end_headers()
            return
        asked = self.headers.get("Range")
        Handler.ranges.append(asked)
        start = 0
        if asked and self.path != "/norange":
            start = int(asked.split("=")[1].rstrip("-"))
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{len(DATA) - 1}/{len(DATA)}")
        else:
            self.send_response(200)
        self.send_header("Content-Length", str(len(DATA) - start))
        self.end_headers()
        # /drop breaks the connection after 120000 bytes each time.
        end = start + 120_000 if self.path == "/drop" else len(DATA)
        self.wfile.write(DATA[start:end])


FAKE = """#!/bin/sh
if [ "$1" = list ]; then
  printf '4\\tCore\\tHome\\ten-US\\t12\\t26300\\tClient\\n6\\tProfessional\\tPro\\ten-US\\t12\\t26300\\tClient\\n'
  exit 0
fi
[ "$3" = 6 ] && [ "$5" = --edge ] || { echo "error wrong arguments"; exit 1; }
mkdir -p "$4/Windows/System32" "$4/Windows/SysWOW64" "$4/Users/user/Desktop"
echo new > "$4/Windows/System32/ntdll.dll"
echo total 10
echo done 10
echo ok
"""


FAKE_PACKER = """#!/bin/sh
[ "$1" = unpack ] && [ "$4" = --update ] && [ "$5" = --progress ] || { echo "e wrong arguments"; exit 1; }
echo "p 0 0 update checking"
mkdir -p "$3/c/Windows/System32" && echo phone > "$3/c/Windows/System32/ntdll.dll"
echo "p 5 10 unpack files"
echo id > "$3/.w10m-image"
echo "d unpack: 1 files"
"""


class SetupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        self.dir, self.bin, self.guest = t / "hosnext", t / "bin", t / "guest"
        for d in (self.dir, self.bin, self.guest):
            d.mkdir()
        (self.bin / "pntsetup").write_text(FAKE)
        (self.bin / "pntsetup").chmod(0o755)
        (self.guest / "pntshell.exe").write_text("shell")
        Handler.ranges = []

    def tearDown(self):
        self.tmp.cleanup()

    def command(self, path, *more, sha=SHA):
        return [BINARY, "-dir", str(self.dir), "-bin", str(self.bin), "-target", "en-us", "-url",
                f"http://127.0.0.1:{PORT}{path}", "-sha256", sha, "-size", str(len(DATA)), *more]

    def run_setup(self, path, *more, **kw):
        env = dict(os.environ, HOSNEXT_GUEST=str(self.guest))
        return subprocess.run(self.command(path, *more, **kw), capture_output=True, text=True, timeout=60, env=env)

    def esd(self):
        return self.dir / "download/en-us.esd"

    def test_resume_after_drops_and_redirect(self):
        r = self.run_setup("/moved", "-download-only")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.esd().read_bytes(), DATA)
        self.assertIn("retry 1 ", r.stdout)
        self.assertIn("bytes=120000-", Handler.ranges)

    def test_server_ignores_range(self):
        (self.dir / "download").mkdir()
        (self.dir / "download/en-us.esd.part").write_bytes(b"x" * 1000)
        r = self.run_setup("/norange", "-download-only")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(self.esd().read_bytes(), DATA)

    def test_damaged_and_https(self):
        r = self.run_setup("/ok", sha="0" * 64)
        self.assertEqual(r.returncode, 1)
        self.assertIn("error ", r.stdout)
        self.assertEqual(list((self.dir / "download").iterdir()), [])
        r = self.run_setup("/https")
        self.assertIn("error not an http URL", r.stdout)

    def test_install_keeps_files(self):
        desktop = self.dir / "rootfs/Users/user/Desktop"
        desktop.mkdir(parents=True)
        (desktop / "mine.txt").write_text("mine")
        r = self.run_setup("/ok")
        self.assertEqual(r.returncode, 0, r.stdout)
        for line in ("step unpack", "progress 10 10", "step programs", "step finish", "done"):
            self.assertIn(line, r.stdout.splitlines())
        self.assertEqual((desktop / "mine.txt").read_text(), "mine")
        self.assertEqual((self.dir / "rootfs/Windows/System32/pntshell.exe").read_text(), "shell")
        self.assertFalse((self.dir / "rootfs.old").exists())
        self.assertFalse(self.esd().exists())

    def test_repairs_interrupted_finish(self):
        (self.dir / "rootfs.old").mkdir()
        (self.dir / "rootfs.old/mark").write_text("old")
        self.run_setup("/https")
        self.assertTrue((self.dir / "rootfs/mark").exists())

    def test_sigterm_during_retries(self):
        cmd = self.command("/ok")
        cmd[cmd.index("-url") + 1] = "http://127.0.0.1:1/none"
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        time.sleep(0.5)
        p.send_signal(signal.SIGTERM)
        out, _ = p.communicate(timeout=10)
        self.assertEqual(p.returncode, 1)
        self.assertIn("error stopped", out)


    # ---- Windows 10 Mobile: from a file, with WinDroid's unpacker or a stand-in for it

    def pack(self, real):
        """Puts an unpacker into bin/mobile, and a windows.w10p into the download folder."""
        (self.bin / "mobile").mkdir(exist_ok=True)
        (self.dir / "download").mkdir(exist_ok=True)
        tool, pack = self.bin / "mobile/w10m-pack", self.dir / "download/windows.w10p"
        if real:
            shutil.copy(PACKER, tool)
            drive = pathlib.Path(self.tmp.name) / "drive"
            (drive / "c/Windows/System32").mkdir(parents=True, exist_ok=True)
            (drive / "c/Windows/System32/ntdll.dll").write_bytes(b"phone" * 9000)
            (drive / "security.bin").write_bytes(b"rights")
            subprocess.check_call([tool, "pack", drive, pack, "--codec", "lzma"], stdout=subprocess.DEVNULL)
        else:
            tool.write_text(FAKE_PACKER)
            tool.chmod(0o755)
            pack.write_bytes(b"x" * 100 + (100).to_bytes(8, "little") + bytes(40) + b"W10MPAK1")
        return pack

    def run_mobile(self):
        return subprocess.run([BINARY, "-dir", str(self.dir), "-bin", str(self.bin), "-target", "mobile"],
                              capture_output=True, text=True, timeout=60)

    def mobile(self, real):
        self.pack(real)
        r = self.run_mobile()
        self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (0, "done"), r.stdout)
        self.assertIn("step unpack\n", r.stdout)
        self.assertTrue((self.dir / "mobile/c/Windows/System32/ntdll.dll").exists())
        self.assertTrue((self.dir / "mobile/.w10m-image").exists())
        # It stays until the first start is over, under the name that hosnext-boot looks for.
        self.assertTrue((self.dir / "mobile.w10p").exists())
        self.assertFalse((self.dir / "download/windows.w10p").exists())
        # Again, over the one that is there: what the user has put there stays.
        mine = self.dir / "mobile/c/mine.txt"
        mine.write_text("mine")
        self.pack(real)
        self.assertEqual(self.run_mobile().returncode, 0)
        self.assertEqual(mine.read_text(), "mine")

    def test_mobile(self):
        self.mobile(False)
        self.assertIn("progress 5 10\n", (self.pack(False), self.run_mobile())[1].stdout)

    def test_mobile_after_an_erasing_that_was_cut_off(self):
        (self.dir / "mobile.erased/c").mkdir(parents=True)
        self.mobile(False)
        self.assertFalse((self.dir / "mobile.erased").exists())

    def test_mobile_with_the_real_unpacker(self):
        if not PACKER:
            self.skipTest("W10M_PACK does not name one")
        self.mobile(True)

    def test_mobile_without_a_whole_file(self):
        (self.dir / "download").mkdir()
        self.assertIn("error there is no windows.w10p in", self.run_mobile().stdout)
        whole = self.pack(False).read_bytes()
        for wrong in (b"", b"short", whole[:-1], b"x" * 200, whole[:100] + b"\xff" * 8 + whole[108:]):
            (self.dir / "download/windows.w10p").write_bytes(wrong)
            r = self.run_mobile()
            self.assertIn("error windows.w10p is not complete", r.stdout)
            self.assertEqual(r.returncode, 1)
        # What was there before is not touched, and the file can be replaced.
        self.assertFalse((self.dir / "mobile.w10p").exists())

    def test_mobile_tells_what_is_wrong(self):
        self.pack(False)
        (self.bin / "mobile/w10m-pack").write_text("#!/bin/sh\necho 'e not enough space: 1 MB are free'\nexit 1\n")
        self.assertIn("error not enough space: 1 MB are free\n", self.run_mobile().stdout)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as build:
        if len(sys.argv) > 1:
            BINARY = str(pathlib.Path(sys.argv.pop(1)).resolve())
        else:
            BINARY = os.path.join(build, "hosnext-setup")
            subprocess.check_call(["clang++", "-std=c++20", "-Wall", "-Wextra", "-Werror", "-fno-exceptions",
                                   str(HERE / "download.cpp"), str(HERE / "main.cpp"), "-o", BINARY])
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        PORT = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        unittest.main()
