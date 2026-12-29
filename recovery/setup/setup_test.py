#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of hosnext-setup: makes a small update package with real (tiny) EROFS images and
installs, upgrades, resets and erases it.

    clang++ -std=c++20 -DHOSNEXT_TEST recovery/setup/*.cpp -lssl -lcrypto -lz -o /tmp/hosnext-setup
    python3 recovery/setup/setup_test.py /tmp/hosnext-setup
"""
import gzip
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

SVC = 0xD4000001


def erofs(tree):
    """An uncompressed EROFS image of {name: bytes | dict | ('link', target)}."""
    nodes = []  # (mode, data)

    def add(item):
        nid = len(nodes)
        nodes.append(None)
        if isinstance(item, dict):
            entries = [(name, add(child), 2 if isinstance(child, dict) else 1)
                       for name, child in sorted(item.items())]
            offset = 12 * len(entries)
            heads, names = b"", b""
            for name, child, kind in entries:
                heads += struct.pack("<QHBB", child, offset + len(names), kind, 0)
                names += name.encode()
            nodes[nid] = (0o040755, heads + names)
        elif isinstance(item, tuple):
            nodes[nid] = (0o120777, item[1].encode())
        else:
            nodes[nid] = (0o100755, item)
        return nid

    add(tree)
    meta = 1  # in blocks
    first = meta + (len(nodes) * 32 + 4095) // 4096
    table, body = b"", b""
    for mode, data in nodes:
        table += struct.pack("<HHHHIIIIII", 0, 0, mode, 1, len(data), 0,
                             first + len(body) // 4096, 0, 0, 0)
        body += data + bytes(-len(data) % 4096)
    head = bytearray(4096)
    struct.pack_into("<I", head, 1024, 0xE0F5E1E2)
    head[1036] = 12
    struct.pack_into("<I", head, 1064, meta)
    return bytes(head) + table + bytes(-len(table) % 4096) + body


def library():
    """A shared object with one executable segment: a call that is msh's, one that is not."""
    code = [0xD2800008 | 56 << 5, SVC, 0xD2800008 | 63 << 5, SVC]  # openat, read
    text = struct.pack("<%dI" % len(code), *code)
    elf = bytearray(b"\x7fELF" + bytes(60))
    struct.pack_into("<Q", elf, 32, 64)
    struct.pack_into("<H", elf, 56, 1)
    elf += struct.pack("<IIQQQQQQ", 1, 5, 120, 120, 120, len(text), len(text), 4096)
    return bytes(elf) + text


def cpio(files):
    out = b""
    for name, mode, data in files + [("TRAILER!!!", 0, b"")]:
        fields = [0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0]
        out += ("070701" + "".join("%08x" % f for f in fields)).encode() + name.encode() + b"\0"
        out += bytes(-len(out) % 4) + data
        out += bytes(-len(out) % 4)
    return bytes(2048) + gzip.compress(out)


def package(path, images, model="HBN-AL00"):
    records = b""
    for name, data in images:
        records += name.encode().ljust(32, b"\0") + bytes(15) + struct.pack("<Q", len(data))
        records += hashlib.sha256(data).digest()
    head = struct.pack("<HH", 5, len(records)) + records
    head += bytes(65536)  # as in a real one, the files are at the very end
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("package_info", "deviceModel=%s\nversionCode=20700107\n" % model)
        z.writestr("update.bin", head + b"".join(d for _, d in images))


def msh(path, extra):
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as t:
        hosts = json.dumps({"services": []}).encode()
        files = {"numbers/entry": b"0x2000010000\n", "numbers/calls": b"#define CALLS(X) X(56)\n",
                 "root/vendor/etc/init.msh.cfg": hosts, "recovery/lib64/libmsh_recovery.so": b"r",
                 "phone/system/etc/ours": extra}
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))


def main():
    program = os.path.abspath(sys.argv[1])
    work = tempfile.mkdtemp(prefix="hosnext-setup-")
    data = os.path.join(work, "data")
    env = dict(os.environ, HOSNEXT_DATA=data, HOSNEXT_MSH_BIN=os.path.join(work, "msh.bin"),
               HOSNEXT_ROOM="1000000")

    def run(*args, ok=True):
        r = subprocess.run([program, *args], env=env, capture_output=True, text=True)
        assert (r.returncode == 0) == ok, (args, r.returncode, r.stdout, r.stderr)
        assert r.stdout.splitlines()[-1].startswith("done" if ok else "error "), r.stdout
        return r.stdout

    sound = (b'<adapter name="primary"><pipe name="a" x="1"></pipe>\n  <pipe name="fast">FLAG_FAST'
             b'</pipe><route supportPipes="a,fast"/></adapter>')
    services = {"services": [{"name": "x", "path": ["/bin/hdf_devhost"]}, {"name": "y", "n": 1}]}
    system = erofs({"system": {
        "bin": {"init": b"init"},
        "lib": {"ld-musl-aarch64.so.1": library()},
        "etc": {"init": {"resource_schedule_service.cfg": json.dumps(services).encode()}},
        "abs": ("link", "/system/bin/init"),
    }})
    vendor = erofs({"etc": {"audio": {"audio_policy_config.xml": sound}, "init": {"a.cfg": b"{}"}}})
    images = [("system", system), ("vendor", vendor), ("sys_prod", erofs({"etc": {}})),
              ("chip_prod", erofs({"etc": {"init": {"b.cfg": b"{}"}}})),
              ("updater_ramdisk", cpio([("bin", 0o040755, b""), ("bin/updater", 0o100755, b"u"),
                                        ("sh", 0o120777, b"/bin/updater")])),
              ("kernel", os.urandom(1000))]
    os.makedirs(os.path.join(data, "download"))
    msh(env["HOSNEXT_MSH_BIN"], b"one")
    zip_path = os.path.join(data, "download", "fake.zip")

    package(zip_path, images, model="XXX-AL00")
    assert "not for" in run("install", "phone", "--file", "fake.zip", ok=False)
    package(zip_path, images[:5] + [("kernel", b"x")])
    out = run("install", "phone", "--file", "fake.zip")
    assert "step adapt" in out and "step finish" in out, out

    c = os.path.join(data, "phone")
    at = lambda *p: os.path.join(c, *p)
    read = lambda *p: open(at(*p), "rb").read()
    assert os.path.exists(at("installed")) and not os.path.exists(c + ".new")
    assert read("root/system/bin/init") == b"init" and os.access(at("root/system/bin/init"), os.X_OK)
    assert os.readlink(at("root/init")) == "system/bin/init"
    assert os.readlink(at("root/system/abs")) == "../system/bin/init"
    assert os.readlink(at("recovery/sh")) == "bin/updater"
    assert read("recovery/lib64/libmsh_recovery.so") == b"r"
    assert os.path.isdir(at("root/vendor/etc/init.hw")) and os.path.isdir(at("root/vendor/etc/init"))

    # the library: openat jumps to a stub, read stays a system call
    musl = read("root/system/lib/ld-musl-aarch64.so.1")
    stubs = read("root/system/lib/ld-musl-aarch64.so.1.stubs")
    words = struct.unpack("<4I", musl[120:136])
    end = 4096
    assert words[1] >> 26 == 5 and words[3] == SVC, words
    assert 124 + (words[1] & 0x3FFFFFF) * 4 == end + 24, words
    assert struct.unpack("<Q", stubs[:8])[0] == 0x2000010000 and len(stubs) == 24 + 16
    assert struct.unpack("<4I", stubs[8:24]) == (0xA9BF47F0, 0x58FFFFB0, 0xD61F0200, 0xD503201F)
    assert struct.unpack("<I", stubs[36:40])[0] == 0x14000000 | ((128 - (end + 36)) // 4 & 0x3FFFFFF)
    assert read("original/system/lib/ld-musl-aarch64.so.1") == library()

    xml = read("root/vendor/etc/audio/audio_policy_config.xml")
    assert b"FLAG_FAST" not in xml and b'supportPipes="a"' in xml, xml
    cfg = json.loads(read("root/system/etc/init/resource_schedule_service.cfg"))
    assert [s["name"] for s in cfg["services"]] == ["y"]

    tee = at("root/dev/msh_tee/huks")
    assert len(os.listdir(tee)) == 11
    for name in ("root", "ca", "device"):
        subprocess.run(["openssl", "x509", "-inform", "DER", "-in", f"{tee}/{name}.der",
                        "-out", f"{work}/{name}.pem"], check=True)
    subprocess.run(["openssl", "verify", "-CAfile", f"{work}/root.pem", "-untrusted",
                    f"{work}/ca.pem", f"{work}/device.pem"], check=True, capture_output=True)

    assert "installed already" in run("install", "phone", "--file", "fake.zip", ok=False)
    assert "step" not in run("upgrade", "phone")
    msh(env["HOSNEXT_MSH_BIN"], b"two")
    assert "step adapt" in run("upgrade", "phone")
    assert read("root/system/etc/ours") == b"two"
    assert read("root/system/lib/ld-musl-aarch64.so.1") == musl  # from the original again

    os.makedirs(at("root/data/app/locked"))
    os.chmod(at("root/data/app/locked"), 0)
    run("reset", "phone")
    assert os.listdir(at("root/data")) == []
    run("erase", "phone")
    assert not os.path.exists(c)

    package(zip_path, [("system", system)] + images[1:5])
    with zipfile.ZipFile(zip_path) as z:
        info, update = z.read("package_info"), bytearray(z.read("update.bin"))
    update[-1] ^= 1
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("package_info", info)
        z.writestr("update.bin", bytes(update))
    assert "its sum is wrong" in run("install", "phone", "--file", "fake.zip", ok=False)
    assert not os.path.exists(c + ".new") and not os.path.exists(c)
    subprocess.run(["rm", "-rf", work], check=True)
    print("ok")


if __name__ == "__main__":
    main()
