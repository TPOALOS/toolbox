import bz2
import gzip
import io
import json
import lzma
import os
import shutil
import stat
import struct
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

import zipcheck


def read_bytes(p):
    with open(p, "rb") as f:
        return f.read()


def write_bytes(p, data):
    with open(p, "wb") as f:
        f.write(data)


def rules(rep):
    return sorted(set(f["rule"] for f in rep["findings"]))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="zipcheck-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.opts = zipcheck.build_parser().parse_args(["x"])

    def path(self, name):
        return os.path.join(self.dir, name)

    def make_zip(self, entries, name="a.zip", compression=zipfile.ZIP_DEFLATED):
        """entries: list of (name, data, mode_or_None, create_system)."""
        p = self.path(name)
        with zipfile.ZipFile(p, "w", compression) as zf:
            for e in entries:
                n, data = e[0], e[1]
                mode = e[2] if len(e) > 2 else None
                zi = zipfile.ZipInfo(n)
                zi.compress_type = compression
                if mode is not None:
                    zi.create_system = 3
                    zi.external_attr = mode << 16
                zf.writestr(zi, data)
        return p

    def make_tar(self, members, name="a.tar", mode="w"):
        """members: list of TarInfo (or (TarInfo, bytes))."""
        p = self.path(name)
        with tarfile.open(p, mode) as tf:
            for m in members:
                if isinstance(m, tuple):
                    tf.addfile(m[0], io.BytesIO(m[1]))
                else:
                    tf.addfile(m)
        return p

    def ti(self, name, typ=tarfile.REGTYPE, linkname="", mode=0o644, data=b"", **kw):
        t = tarfile.TarInfo(name)
        t.type = typ
        t.linkname = linkname
        t.mode = mode
        t.size = len(data) if typ == tarfile.REGTYPE else 0
        for k, v in kw.items():
            setattr(t, k, v)
        return (t, data) if typ == tarfile.REGTYPE else t

    def scan(self, p, **over):
        for k, v in over.items():
            setattr(self.opts, k, v)
        return zipcheck.inspect(p, self.opts)


class ZipNameTests(Base):
    def test_clean_zip(self):
        rep = self.scan(self.make_zip([("a.txt", b"hi"), ("d/b.txt", b"yo")]))
        self.assertEqual(rep["findings"], [])
        self.assertIsNone(rep["error"])
        self.assertEqual(rep["members"], 2)

    def test_dotdot_traversal(self):
        rep = self.scan(self.make_zip([("../evil.txt", b"x")]))
        self.assertIn("path-traversal", rules(rep))

    def test_deep_dotdot(self):
        rep = self.scan(self.make_zip([("a/b/../../../evil", b"x")]))
        self.assertIn("path-traversal", rules(rep))

    def test_inner_dotdot_is_low(self):
        rep = self.scan(self.make_zip([("a/../b.txt", b"x")]))
        self.assertEqual(rules(rep), ["dotdot-component"])
        self.assertEqual(rep["findings"][0]["severity"], "LOW")

    def test_backslash_traversal(self):
        rep = self.scan(self.make_zip([("..\\..\\evil.txt", b"x")]))
        self.assertIn("path-traversal", rules(rep))

    def test_absolute_path(self):
        rep = self.scan(self.make_zip([("/etc/cron.d/x", b"x")]))
        self.assertIn("absolute-path", rules(rep))

    def test_unc_path(self):
        rep = self.scan(self.make_zip([("\\\\server\\share\\x", b"x")]))
        self.assertIn("absolute-path", rules(rep))

    def test_drive_letter(self):
        rep = self.scan(self.make_zip([("C:\\Windows\\x.dll", b"x")]))
        self.assertIn("drive-letter", rules(rep))

    def test_reserved_windows_name(self):
        rep = self.scan(self.make_zip([("dir/CON.txt", b"x"), ("nul", b"y"), ("com1", b"z")]))
        self.assertEqual(len([f for f in rep["findings"] if f["rule"] == "windows-reserved-name"]), 3)

    def test_windows_invalid_and_trailing_dot(self):
        rep = self.scan(self.make_zip([("ab:stream", b"x"), ("b.", b"y"), ("c ", b"z")]))
        self.assertEqual(len([f for f in rep["findings"] if f["rule"] == "windows-invalid-name"]), 3)

    def test_control_chars_in_name(self):
        rep = self.scan(self.make_zip([("evil\x1b[31mred", b"x")]))
        self.assertIn("control-char", rules(rep))

    def test_nul_in_name_detected_via_orig_filename(self):
        p = self.make_zip([("aa_bb", b"x")])
        data = read_bytes(p).replace(b"aa_bb", b"aa\x00bb")
        write_bytes(p, data)
        rep = self.scan(p)
        self.assertIn("control-char", rules(rep))

    def test_bidi_spoofing(self):
        rep = self.scan(self.make_zip([("invoice\u202egpj.exe", b"x")]))
        self.assertIn("spoofing-char", rules(rep))

    def test_duplicate_names(self):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            p = self.make_zip([("a.txt", b"1"), ("a.txt", b"2")])
        rep = self.scan(p)
        self.assertIn("duplicate-name", rules(rep))

    def test_duplicate_after_normalisation(self):
        rep = self.scan(self.make_zip([("a/b", b"1"), ("./a//b", b"2")]))
        self.assertIn("duplicate-name", rules(rep))

    def test_case_collision(self):
        rep = self.scan(self.make_zip([("README", b"1"), ("readme", b"2")]))
        self.assertEqual(rules(rep), ["case-collision"])

    def test_long_component(self):
        rep = self.scan(self.make_zip([("a" * 300, b"1")]))
        self.assertIn("long-name", rules(rep))

    def test_nested_archive(self):
        rep = self.scan(self.make_zip([("inner.zip", b"PK"), ("x.tar.gz", b"x")]))
        self.assertIn("nested-archive", rules(rep))


class ZipLinkTests(Base):
    LNK = 0o120777

    def test_symlink_absolute(self):
        rep = self.scan(self.make_zip([("l", b"/etc/passwd", self.LNK)]))
        self.assertIn("symlink-escape", rules(rep))

    def test_symlink_relative_escape(self):
        rep = self.scan(self.make_zip([("a/l", b"../../secret", self.LNK)]))
        self.assertIn("symlink-escape", rules(rep))

    def test_symlink_inside_ok(self):
        rep = self.scan(self.make_zip([("a/l", b"../b/file", self.LNK), ("b/file", b"x", 0o644)]))
        self.assertEqual(rep["findings"], [])

    def test_write_through_escaping_symlink(self):
        rep = self.scan(self.make_zip([("link", b"/etc", self.LNK), ("link/passwd", b"x", 0o644)]))
        f = [x for x in rep["findings"] if x["rule"] == "write-through-symlink"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "HIGH")

    def test_write_through_internal_symlink_is_medium(self):
        rep = self.scan(self.make_zip([("d/", b"", 0o40755), ("link", b"d", self.LNK), ("link/x", b"x", 0o644)]))
        f = [x for x in rep["findings"] if x["rule"] == "write-through-symlink"]
        self.assertEqual(f[0]["severity"], "MEDIUM")

    def test_device_node(self):
        rep = self.scan(self.make_zip([("dev0", b"", 0o020666)]))
        self.assertIn("device-file", rules(rep))

    def test_fifo(self):
        rep = self.scan(self.make_zip([("pipe", b"", 0o010644)]))
        self.assertIn("special-file", rules(rep))

    def test_setuid_setgid(self):
        rep = self.scan(self.make_zip([("su", b"x", 0o104755), ("sg", b"x", 0o102755)]))
        self.assertEqual(rules(rep), ["setgid", "setuid"])

    def test_oversized_symlink_target_not_read(self):
        rep = self.scan(self.make_zip([("l", b"a" * 5000, self.LNK)]))
        self.assertIn("link-unreadable", rules(rep))


class ZipBombTests(Base):
    def test_ratio_bomb_member(self):
        rep = self.scan(self.make_zip([("zeros", b"\0" * (5 * 1024 * 1024))]))
        self.assertIn("bomb-member-ratio", rules(rep))
        self.assertIn("bomb-ratio", rules(rep))

    def test_total_size_limit(self):
        rep = self.scan(self.make_zip([("a", b"x" * 2000), ("b", b"y" * 2000)], compression=zipfile.ZIP_STORED),
                        max_total=3000)
        self.assertIn("bomb-total-size", rules(rep))

    def test_member_count(self):
        rep = self.scan(self.make_zip([("f%d" % i, b"x") for i in range(30)]), max_members=10)
        self.assertIn("bomb-member-count", rules(rep))

    def test_scan_members_cap(self):
        rep = self.scan(self.make_zip([("f%d" % i, b"x") for i in range(30)]), scan_members=5)
        self.assertTrue(rep["truncated"])
        self.assertIn("scan-truncated", rules(rep))

    def test_overlapping_entries(self):
        p = self.make_zip([("a", b"x" * 50), ("b", b"y" * 50)], compression=zipfile.ZIP_STORED)
        data = bytearray(read_bytes(p))
        # point second central-directory entry's local header offset at the first (offset 0)
        cd = data.rfind(b"PK\x01\x02")
        struct.pack_into("<L", data, cd + 42, 0)
        write_bytes(p, bytes(data))
        rep = self.scan(p)
        self.assertIn("overlapping-entries", rules(rep))

    def test_encrypted_flag(self):
        p = self.make_zip([("secret.txt", b"x" * 20)], compression=zipfile.ZIP_STORED)
        data = bytearray(read_bytes(p))
        cd = data.rfind(b"PK\x01\x02")
        struct.pack_into("<H", data, cd + 8, 1)
        write_bytes(p, bytes(data))
        rep = self.scan(p)
        self.assertIn("encrypted-member", rules(rep))

    def test_huge_declared_entries_not_enumerated(self):
        p = self.make_zip([("a", b"x")])
        data = bytearray(read_bytes(p))
        eocd = data.rfind(b"PK\x05\x06")
        struct.pack_into("<HH", data, eocd + 8, 60000, 60000)
        write_bytes(p, bytes(data))
        rep = self.scan(p, scan_members=1000)
        self.assertIn("scan-truncated", rules(rep))
        self.assertTrue(rep["truncated"])


class TarTests(Base):
    def test_clean_tar(self):
        rep = self.scan(self.make_tar([self.ti("a.txt", data=b"hi"), self.ti("d/", tarfile.DIRTYPE, mode=0o755)]))
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["format"], "tar")

    def test_traversal_and_absolute(self):
        rep = self.scan(self.make_tar([self.ti("../x", data=b"1"), self.ti("/etc/x", data=b"2")]))
        self.assertEqual(rules(rep), ["absolute-path", "path-traversal"])

    def test_symlink_escape(self):
        rep = self.scan(self.make_tar([self.ti("l", tarfile.SYMTYPE, "../../etc/passwd")]))
        self.assertIn("symlink-escape", rules(rep))

    def test_symlink_inside_ok(self):
        rep = self.scan(self.make_tar([self.ti("a/l", tarfile.SYMTYPE, "b")]))
        self.assertEqual(rep["findings"], [])

    def test_hardlink_escape(self):
        rep = self.scan(self.make_tar([self.ti("h", tarfile.LNKTYPE, "/etc/shadow")]))
        self.assertIn("hardlink-escape", rules(rep))

    def test_hardlink_dotdot_from_root(self):
        rep = self.scan(self.make_tar([self.ti("h", tarfile.LNKTYPE, "../outside")]))
        self.assertIn("hardlink-escape", rules(rep))

    def test_hardlink_inside_ok(self):
        rep = self.scan(self.make_tar([self.ti("a", data=b"x"), self.ti("h", tarfile.LNKTYPE, "a")]))
        self.assertEqual(rep["findings"], [])

    def test_devices_and_fifo(self):
        rep = self.scan(self.make_tar([self.ti("c", tarfile.CHRTYPE, devmajor=1, devminor=3),
                                       self.ti("b", tarfile.BLKTYPE, devmajor=8, devminor=0),
                                       self.ti("f", tarfile.FIFOTYPE)]))
        self.assertEqual(len([f for f in rep["findings"] if f["rule"] == "device-file"]), 2)
        self.assertIn("special-file", rules(rep))

    def test_setuid(self):
        rep = self.scan(self.make_tar([self.ti("su", mode=0o4755, data=b"x")]))
        self.assertIn("setuid", rules(rep))

    def test_duplicate_member(self):
        rep = self.scan(self.make_tar([self.ti("a", data=b"1"), self.ti("a", data=b"2")]))
        self.assertIn("duplicate-name", rules(rep))

    def test_write_through_symlink(self):
        rep = self.scan(self.make_tar([self.ti("l", tarfile.SYMTYPE, "/tmp"), self.ti("l/x", data=b"1")]))
        self.assertIn("write-through-symlink", rules(rep))

    def test_control_char_in_link_target(self):
        rep = self.scan(self.make_tar([self.ti("l", tarfile.SYMTYPE, "a\x07b")]))
        self.assertIn("control-char", rules(rep))

    def test_declared_size_bomb_in_tar(self):
        t = self.ti("big", data=b"")
        t[0].size = 5 * 1024 ** 3
        p = self.path("big.tar")
        with open(p, "wb") as f:
            f.write(t[0].tobuf())          # header only; data claimed but missing
        rep = self.scan(p)
        self.assertIn("bomb-total-size", rules(rep))
        self.assertTrue(rep["error"])        # truncated data is reported, not hidden

    def test_scan_members_cap_tar(self):
        rep = self.scan(self.make_tar([self.ti("f%d" % i, data=b"x") for i in range(30)]), scan_members=5)
        self.assertEqual(rep["members"], 5)
        self.assertTrue(rep["truncated"])

    def test_pax_header_long_name(self):
        rep = self.scan(self.make_tar([self.ti("d/" * 150 + "f", data=b"x")]))
        self.assertIsNone(rep["error"])


class CompressedTarTests(Base):
    def _members(self):
        return [self.ti("ok", data=b"x"), self.ti("../evil", data=b"y")]

    def test_tar_gz(self):
        rep = self.scan(self.make_tar(self._members(), "a.tar.gz", "w:gz"))
        self.assertEqual(rep["format"], "tar.gz")
        self.assertIn("path-traversal", rules(rep))

    def test_tar_bz2(self):
        rep = self.scan(self.make_tar(self._members(), "a.tar.bz2", "w:bz2"))
        self.assertEqual(rep["format"], "tar.bz2")
        self.assertIn("path-traversal", rules(rep))

    def test_tar_xz(self):
        rep = self.scan(self.make_tar(self._members(), "a.tar.xz", "w:xz"))
        self.assertEqual(rep["format"], "tar.xz")
        self.assertIn("path-traversal", rules(rep))

    def test_format_by_magic_not_extension(self):
        p = self.make_tar(self._members(), "innocent.txt", "w:gz")
        self.assertEqual(self.scan(p)["format"], "tar.gz")

    def test_scan_cap_stops_decompression(self):
        big = [self.ti("zeros%d" % i, data=b"\0" * 400000) for i in range(5)]
        rep = self.scan(self.make_tar(big, "bomb.tar.gz", "w:gz"), max_scan=100000)
        self.assertTrue(rep["truncated"])
        self.assertIn("scan-truncated", rules(rep))

    def test_tgz_ratio_bomb(self):
        rep = self.scan(self.make_tar([self.ti("zeros", data=b"\0" * (6 * 1024 * 1024))], "z.tgz", "w:gz"))
        self.assertIn("bomb-ratio", rules(rep))

    def test_truncated_gzip_is_error(self):
        p = self.make_tar([self.ti("a", data=b"x" * 5000), self.ti("b", data=os.urandom(50000))], "t.tar.gz", "w:gz")
        data = read_bytes(p)
        write_bytes(p, data[:len(data) // 2])
        rep = self.scan(p)
        self.assertTrue(rep["error"])

    def test_multi_member_gzip(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tf:
            t = tarfile.TarInfo("../x")
            t.size = 1
            tf.addfile(t, io.BytesIO(b"1"))
        blob = raw.getvalue()
        p = self.path("mm.tar.gz")
        with open(p, "wb") as f:
            f.write(gzip.compress(blob[:600]) + gzip.compress(blob[600:]))
        rep = self.scan(p)
        self.assertIn("path-traversal", rules(rep))

    def test_trailing_garbage_after_gzip(self):
        p = self.make_tar(self._members(), "g.tar.gz", "w:gz")
        with open(p, "ab") as f:
            f.write(b"\0" * 100)
        self.assertIsNone(self.scan(p)["error"])

    def test_nothing_is_extracted(self):
        before = set(os.listdir(self.dir))
        p = self.make_tar([self.ti("../evil", data=b"x")], "e.tar")
        self.scan(p)
        self.assertEqual(set(os.listdir(self.dir)), before | {"e.tar"})
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.dir), "evil")))


class HostileInputTests(Base):
    def test_empty_file(self):
        p = self.path("e.zip")
        open(p, "wb").close()
        self.assertTrue(self.scan(p)["error"])

    def test_random_bytes(self):
        p = self.path("r.bin")
        write_bytes(p, os.urandom(4096))
        self.assertIn("unrecognised", self.scan(p)["error"])

    def test_garbage_with_zip_magic(self):
        p = self.path("g.zip")
        write_bytes(p, b"PK\x03\x04" + os.urandom(300))
        self.assertTrue(self.scan(p)["error"])

    def test_garbage_with_gzip_magic(self):
        p = self.path("g.gz")
        write_bytes(p, b"\x1f\x8b\x08\x00" + os.urandom(300))
        self.assertTrue(self.scan(p)["error"])

    def test_gzip_of_non_tar(self):
        p = self.path("t.gz")
        write_bytes(p, gzip.compress(b"hello world" * 100))
        self.assertTrue(self.scan(p)["error"])

    def test_directory_input(self):
        self.assertEqual(self.scan(self.dir)["error"], "not a regular file")

    def test_missing_file(self):
        self.assertIn("cannot open", self.scan(self.path("nope.zip"))["error"])

    def test_fifo_input_not_opened(self):
        p = self.path("fifo")
        os.mkfifo(p)
        self.assertEqual(self.scan(p)["error"], "not a regular file")

    def test_symlink_input_followed_read_only(self):
        real = self.make_zip([("a", b"x")])
        link = self.path("link.zip")
        os.symlink(real, link)
        self.assertIsNone(self.scan(link)["error"])

    def test_safe_rendering_of_hostile_names(self):
        s = zipcheck.safe("a\x1b[2Jb\u202e\x00")
        self.assertNotIn("\x1b", s)
        self.assertNotIn("\u202e", s)
        self.assertNotIn("\x00", s)

    def test_findings_cap(self):
        entries = [("../x%d" % i, b"1") for i in range(50)]
        rep = self.scan(self.make_zip(entries), max_findings=10)
        self.assertEqual(len(rep["findings"]), 10)
        self.assertGreater(rep["dropped_findings"], 0)

    def test_parse_size(self):
        self.assertEqual(zipcheck.parse_size("2K"), 2048)
        self.assertEqual(zipcheck.parse_size("1G"), 1024 ** 3)
        with self.assertRaises(Exception):
            zipcheck.parse_size("lots")

    def test_oversized_header_read_refused(self):
        r = zipcheck._Plain(io.BytesIO(b"x" * 10))
        with self.assertRaises(zipcheck.ArchiveError):
            r.read(10 ** 9)

    def test_pax_huge_header_refused(self):
        # A pax extended header claiming 100 MiB must not be read into memory.
        t = tarfile.TarInfo("././@PaxHeader")
        t.type = tarfile.XHDTYPE
        t.size = 100 * 1024 * 1024
        p = self.path("pax.tar")
        write_bytes(p, t.tobuf())
        rep = self.scan(p)
        self.assertTrue(rep["error"])


class CliTests(Base):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = zipcheck.main(list(args))
        return code, buf.getvalue()

    def test_exit_0_clean(self):
        code, out = self.run_cli(self.make_zip([("a", b"x")]))
        self.assertEqual(code, 0)
        self.assertIn("clean", out)

    def test_exit_1_findings(self):
        code, out = self.run_cli(self.make_zip([("../a", b"x")]))
        self.assertEqual(code, 1)
        self.assertIn("path-traversal", out)

    def test_exit_2_bad_input(self):
        code, _ = self.run_cli(self.path("missing.zip"))
        self.assertEqual(code, 2)

    def test_exit_2_usage(self):
        self.assertEqual(zipcheck.main([]), 2)

    def test_exit_2_beats_findings(self):
        code, _ = self.run_cli(self.make_zip([("../a", b"x")]), self.path("missing.zip"))
        self.assertEqual(code, 2)

    def test_json_output(self):
        code, out = self.run_cli("--json", self.make_zip([("../a", b"x")]))
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["archives"][0]["findings"][0]["rule"], "path-traversal")
        self.assertEqual(data["exit_code"], 1)

    def test_json_escapes_control_chars(self):
        code, out = self.run_cli("--json", self.make_zip([("a\x1bb", b"x")]))
        self.assertNotIn("\x1b", out)
        self.assertEqual(json.loads(out)["archives"][0]["findings"][0]["member"], "a\x1bb")

    def test_text_output_hides_escape_bytes(self):
        code, out = self.run_cli(self.make_zip([("a\x1b[31mb", b"x")]))
        self.assertNotIn("\x1b", out)

    def test_min_severity_filters(self):
        p = self.make_zip([("a/../b", b"x")])
        self.assertEqual(self.run_cli(p)[0], 1)
        self.assertEqual(self.run_cli("--min-severity", "medium", p)[0], 0)

    def test_multiple_archives(self):
        a = self.make_zip([("ok", b"x")], "ok.zip")
        b = self.make_tar([self.ti("/abs", data=b"x")], "bad.tar")
        code, out = self.run_cli("--json", a, b)
        self.assertEqual(code, 1)
        self.assertEqual(len(json.loads(out)["archives"]), 2)

    def test_custom_member_limit_via_cli(self):
        p = self.make_zip([("f%d" % i, b"x") for i in range(20)])
        self.assertEqual(self.run_cli("--max-members", "5", p)[0], 1)

    def test_bad_option_value(self):
        self.assertEqual(zipcheck.main(["--max-ratio", "0", "x"]), 2)


if __name__ == "__main__":
    unittest.main()
