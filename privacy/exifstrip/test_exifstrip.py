import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
import zlib

import exifstrip as ex


# ----------------------------------------------------------- synthetic images
def ifd(entries, base, endian):
    """Build one IFD + its data area placed at file offset ``base``. entries: (tag, type, python value)."""
    e = endian
    entries = sorted(entries)
    size = 2 + 12 * len(entries) + 4
    data, body = b"", b""
    for tag, typ, value in entries:
        if typ == 2:
            raw, count = value.encode() + b"\x00", len(value) + 1
        elif typ == 3:
            raw, count = struct.pack(e + "%dH" % len(value), *value), len(value)
        elif typ == 4:
            raw, count = struct.pack(e + "%dI" % len(value), *value), len(value)
        elif typ == 5:
            raw, count = b"".join(struct.pack(e + "II", n, d) for n, d in value), len(value)
        else:
            raise AssertionError(typ)
        if len(raw) <= 4:
            slot = raw.ljust(4, b"\x00")
        else:
            slot = struct.pack(e + "I", base + size + len(data))
            data += raw + (b"\x00" if len(raw) % 2 else b"")
        body += struct.pack(e + "HHI", tag, typ, count) + slot
    return struct.pack(e + "H", len(entries)) + body + b"\x00\x00\x00\x00", data


def make_tiff(endian="MM", make="Acme", model="PhotoMax 9", orientation=6, gps=(41.0082, 28.9784), serial="SN12345",
              software="EditorPro 1.0", taken="2026:11:08 14:03:11", thumbnail=False, owner=None):
    e = ">" if endian == "MM" else "<"
    sub_entries = [(0x9003, 2, taken)]
    if serial:
        sub_entries.append((0xA431, 2, serial))
    if owner:
        sub_entries.append((0xA430, 2, owner))
    main = [(0x010F, 2, make), (0x0110, 2, model), (0x0131, 2, software), (0x8769, 4, (0,))]
    if orientation:
        main.append((0x0112, 3, (orientation,)))
    if gps:
        main.append((0x8825, 4, (0,)))
    header_len = 8
    # placeholder pass to learn sizes
    ifd0, d0 = ifd(main, header_len, e)
    exif_off = header_len + len(ifd0) + len(d0)
    sub, dsub = ifd(sub_entries, exif_off, e)
    gps_off = exif_off + len(sub) + len(dsub)
    main = [(t, ty, (exif_off,)) if t == 0x8769 else (t, ty, (gps_off,)) if t == 0x8825 else (t, ty, v) for t, ty, v in main]
    ifd0, d0 = ifd(main, header_len, e)
    out = ifd0 + d0 + sub + dsub
    if gps:
        def dms(x):
            x = abs(x)
            d = int(x)
            m = int((x - d) * 60)
            s = round(((x - d) * 60 - m) * 60 * 10000)
            return ((d, 1), (m, 1), (s, 10000))
        gblock, gdat = ifd([(1, 2, "N" if gps[0] >= 0 else "S"), (2, 5, dms(gps[0])), (3, 2, "E" if gps[1] >= 0 else "W"),
                            (4, 5, dms(gps[1])), (6, 5, ((35, 1),))], gps_off, e)
        out += gblock + gdat
    tiff = (b"II*\x00" if endian == "II" else b"MM\x00*") + struct.pack(e + "I", 8) + out
    if thumbnail:  # point IFD0's "next IFD" at something non-zero
        pos = 8 + 2 + 12 * len(main)
        tiff = tiff[:pos] + struct.pack(e + "I", len(tiff)) + tiff[pos + 4:] + b"\x00\x00"
    return tiff


def seg(marker, payload):
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def make_jpeg(exif=True, xmp=False, iptc=False, comment=False, icc=False, **kw):
    parts = [b"\xff\xd8", seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")]
    if exif:
        parts.append(seg(0xE1, b"Exif\x00\x00" + make_tiff(**kw)))
    if xmp:
        parts.append(seg(0xE1, b"http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta>author</x:xmpmeta>"))
    if iptc:
        parts.append(seg(0xED, b"Photoshop 3.0\x008BIM"))
    if comment:
        parts.append(seg(0xFE, b"shot at home"))
    if icc:
        parts.append(seg(0xE2, b"ICC_PROFILE\x00\x01\x01" + b"p" * 20))
    parts += [seg(0xDB, b"\x00" + bytes(range(64))), seg(0xC0, b"\x08\x00\x10\x00\x10\x01\x01\x11\x00"),
              seg(0xC4, b"\x00" + b"\x00" * 16), seg(0xDA, b"\x01\x01\x00\x00\x3f\x00"), b"\x12\x34\xff\x00\x56\x78", b"\xff\xd9"]
    return b"".join(parts)


def chunk(ctype, payload):
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF)


def make_png(text=True, exif=False, time=False, trailing=b""):
    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    parts = [ex.PNG_SIG, chunk(b"IHDR", ihdr)]
    if text:
        parts += [chunk(b"tEXt", b"Author\x00Jane Doe"), chunk(b"tEXt", b"Comment\x00taken at home")]
    if exif:
        parts.append(chunk(b"eXIf", make_tiff()))
    if time:
        parts.append(chunk(b"tIME", struct.pack(">HBBBBB", 2026, 11, 8, 14, 3, 11)))
    parts += [chunk(b"IDAT", zlib.compress(b"\x00" * 14)), chunk(b"IEND", b"")]
    return b"".join(parts) + trailing


def slurp(path):
    with open(path, "rb") as fh:
        return fh.read()


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def put(self, name, data):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data)
        return p


class ExifParseTests(unittest.TestCase):
    def test_big_and_little_endian(self):
        for endian in ("MM", "II"):
            meta = ex.parse_exif(make_tiff(endian=endian))
            self.assertEqual((meta["make"], meta["model"], meta["serial"]), ("Acme", "PhotoMax 9", "SN12345"), endian)
            self.assertEqual(meta["orientation"], (6,))
            self.assertEqual(meta["datetime_original"], "2026:11:08 14:03:11")

    def test_gps_decoding(self):
        meta = ex.parse_exif(make_tiff(gps=(41.0082, 28.9784)))
        self.assertAlmostEqual(meta["gps"]["lat"], 41.0082, places=3)
        self.assertAlmostEqual(meta["gps"]["lon"], 28.9784, places=3)
        self.assertEqual(meta["gps"]["altitude"], 35.0)

    def test_southern_and_western_hemispheres(self):
        meta = ex.parse_exif(make_tiff(gps=(-33.8688, -70.6693)))
        self.assertLess(meta["gps"]["lat"], 0)
        self.assertLess(meta["gps"]["lon"], 0)

    def test_no_gps(self):
        self.assertNotIn("gps", ex.parse_exif(make_tiff(gps=None)))

    def test_thumbnail_flag(self):
        self.assertTrue(ex.parse_exif(make_tiff(thumbnail=True))["thumbnail"])
        self.assertFalse(ex.parse_exif(make_tiff())["thumbnail"])

    def test_malformed_blocks_raise_cleanly(self):
        good = make_tiff()
        cases = [b"", b"XX*\x00\x00\x00\x00\x08", good[:20], good[:8] + b"\xff\xff" + good[10:],
                 b"MM\x00\x2b" + good[4:], b"MM\x00*\x7f\xff\xff\xff"]
        for bad in cases:
            with self.assertRaises(ex.ImageError, msg=bad[:12]):
                ex.parse_exif(bad)

    def test_random_garbage_never_crashes(self):
        import random
        rng = random.Random(1)
        good = bytearray(make_tiff())
        for _ in range(300):
            data = bytearray(good)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            try:
                ex.parse_exif(bytes(data))
            except ex.ImageError:
                pass

    def test_divide_by_zero_in_gps_is_harmless(self):
        self.assertIsNone(ex._gps_degrees(((1, 0), (0, 1), (0, 1)), "N"))


class JpegTests(Base):
    def test_analysis(self):
        kind, meta = ex.analyze(make_jpeg(xmp=True, iptc=True, comment=True, icc=True))
        self.assertEqual(kind, "jpeg")
        for key in ("exif", "xmp", "iptc", "comment", "icc_profile", "gps", "make"):
            self.assertIn(key, meta)

    def test_assessment_levels(self):
        risk, items = ex.assess(ex.analyze(make_jpeg())[1])
        self.assertEqual(risk, "HIGH")
        joined = " | ".join(items)
        self.assertIn("GPS location: 41.00820, 28.97840, altitude 35 m", joined)
        self.assertIn("camera serial number present", joined)
        self.assertIn("camera: Acme PhotoMax 9", joined)
        self.assertIn("date and time taken", joined)

    def test_medium_without_gps_or_serial(self):
        risk, _ = ex.assess(ex.analyze(make_jpeg(gps=None, serial=None))[1])
        self.assertEqual(risk, "MEDIUM")

    def test_clean_jpeg(self):
        self.assertEqual(ex.assess(ex.analyze(make_jpeg(exif=False))[1]), ("NONE", []))

    def test_strip_removes_everything_personal(self):
        data = make_jpeg(xmp=True, iptc=True, comment=True, thumbnail=True, owner="Jane Doe")
        cleaned = ex.strip_jpeg(data)
        for secret in (b"Acme", b"PhotoMax", b"SN12345", b"Jane Doe", b"shot at home", b"xmpmeta", b"Photoshop", b"EditorPro"):
            self.assertNotIn(secret, cleaned)
        self.assertEqual(ex.assess(ex.analyze(cleaned)[1])[0], "NONE")

    def test_strip_keeps_the_picture_data_byte_for_byte(self):
        data = make_jpeg()
        cleaned = ex.strip_jpeg(data)
        self.assertTrue(cleaned.endswith(b"\x12\x34\xff\x00\x56\x78\xff\xd9"))
        self.assertTrue(cleaned.startswith(b"\xff\xd8"))
        segments, _ = ex.parse_jpeg(cleaned)
        markers = [m for m, _ in segments]
        for needed in (0xE0, 0xDB, 0xC0, 0xC4):
            self.assertIn(needed, markers)

    def test_icc_profile_and_adobe_marker_are_kept(self):
        data = make_jpeg(icc=True)
        data = data.replace(seg(0xDB, b"\x00" + bytes(range(64))), seg(0xEE, b"Adobe\x00\x64\x00\x00\x00\x00\x01") + seg(0xDB, b"\x00" + bytes(range(64))))
        cleaned = ex.strip_jpeg(data)
        markers = [(m, p[:5]) for m, p in ex.parse_jpeg(cleaned)[0]]
        self.assertIn((0xE2, b"ICC_P"), markers)
        self.assertIn((0xEE, b"Adobe"), markers)

    def test_orientation_survives(self):
        cleaned = ex.strip_jpeg(make_jpeg(orientation=6))
        meta = ex.analyze(cleaned)[1]
        self.assertEqual(meta["orientation"], (6,))
        self.assertNotIn("make", meta)
        self.assertNotIn("gps", meta)

    def test_orientation_can_be_dropped(self):
        cleaned = ex.strip_jpeg(make_jpeg(orientation=6), keep_orientation=False)
        self.assertNotIn("exif", ex.analyze(cleaned)[1])

    def test_upright_photos_get_no_exif_block_at_all(self):
        for orientation in (None, 1):
            cleaned = ex.strip_jpeg(make_jpeg(orientation=orientation))
            self.assertNotIn("exif", ex.analyze(cleaned)[1], orientation)

    def test_stripping_twice_is_stable(self):
        once = ex.strip_jpeg(make_jpeg())
        self.assertEqual(ex.strip_jpeg(once), once)

    def test_corrupt_jpegs_are_rejected(self):
        good = make_jpeg()
        for bad in (good[:30], b"\xff\xd8", b"\xff\xd8\x00\x01", b"\xff\xd8\xff\xe1\x00\x01", b"\xff\xd8\xff\xe1\xff\xff\x00"):
            with self.assertRaises(ex.ImageError, msg=bad[:10]):
                ex.analyze_jpeg(bad)

    def test_damaged_exif_is_reported_not_fatal(self):
        data = make_jpeg(exif=False).replace(b"\xff\xdb", seg(0xE1, b"Exif\x00\x00" + b"garbage!") + b"\xff\xdb", 1)
        meta = ex.analyze(data)[1]
        self.assertIn("exif_error", meta)
        self.assertEqual(ex.assess(meta)[0], "LOW")
        self.assertNotIn(b"garbage!", ex.strip_jpeg(data))

    def test_image_with_no_scan_data(self):
        data = b"\xff\xd8" + seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00") + b"\xff\xd9"
        self.assertEqual(ex.strip_jpeg(data), data)


class PngTests(Base):
    def test_analysis(self):
        meta = ex.analyze(make_png(exif=True, time=True))[1]
        self.assertEqual(sorted(meta["text_chunks"]), ["Author", "Comment"])
        self.assertTrue(meta["modified_time"])
        self.assertEqual(meta["make"], "Acme")

    def test_strip(self):
        cleaned = ex.strip_png(make_png(exif=True, time=True, trailing=b"HIDDEN-DATA"))
        for secret in (b"Jane Doe", b"taken at home", b"Acme", b"HIDDEN-DATA", b"tIME"):
            self.assertNotIn(secret, cleaned)
        self.assertEqual(ex.assess(ex.analyze(cleaned)[1])[0], "NONE")
        chunks, trailing = ex.png_chunks(cleaned)
        self.assertEqual([c[0] for c in chunks], [b"IHDR", b"IDAT", b"IEND"])
        self.assertEqual(trailing, b"")

    def test_remaining_chunks_are_byte_identical_with_valid_crcs(self):
        original = make_png()
        cleaned = ex.strip_png(original)
        for ctype, payload, raw in ex.png_chunks(cleaned)[0]:
            self.assertEqual(struct.unpack(">I", raw[-4:])[0], zlib.crc32(ctype + payload) & 0xFFFFFFFF)
            self.assertIn(raw, original)

    def test_trailing_data_is_flagged(self):
        risk, items = ex.assess(ex.analyze(make_png(text=False, trailing=b"x" * 40))[1])
        self.assertEqual(risk, "MEDIUM")
        self.assertIn("40 bytes of extra data", " ".join(items))

    def test_broken_pngs(self):
        good = make_png()
        for bad in (good[:20], good[:-12], ex.PNG_SIG + b"\x00\x00\xff\xff" + b"IDAT", b"\x89PNG"):
            with self.assertRaises(ex.ImageError):
                ex.analyze_png(bad)

    def test_clean_png(self):
        self.assertEqual(ex.assess(ex.analyze(make_png(text=False))[1]), ("NONE", []))


class ProcessTests(Base):
    def test_report_only_never_modifies(self):
        p = self.put("a.jpg", make_jpeg())
        before = slurp(p)
        res = ex.process(p)
        self.assertEqual((res["risk"], res["error"], res["output"]), ("HIGH", None, None))
        self.assertEqual(slurp(p), before)
        self.assertEqual(os.listdir(self.d), ["a.jpg"])

    def test_strip_writes_a_clean_copy_next_to_the_original(self):
        p = self.put("holiday.jpg", make_jpeg())
        res = ex.process(p, strip=True)
        out = os.path.join(self.d, "holiday.clean.jpg")
        self.assertEqual((res["error"], res["output"]), (None, out))
        self.assertGreater(res["saved_bytes"], 0)
        self.assertEqual(ex.assess(ex.analyze(slurp(out))[1])[0], "NONE")
        self.assertIn(b"Acme", slurp(p))  # original untouched

    def test_output_dir(self):
        p = self.put("a.png", make_png())
        out_dir = os.path.join(self.d, "out")
        os.makedirs(out_dir)
        res = ex.process(p, strip=True, outdir=out_dir)
        self.assertEqual(res["output"], os.path.join(out_dir, "a.clean.png"))

    def test_existing_output_is_not_overwritten_without_force(self):
        p = self.put("a.jpg", make_jpeg())
        self.assertIsNone(ex.process(p, strip=True)["error"])
        res = ex.process(p, strip=True)
        self.assertIn("already exists", res["error"])
        self.assertIsNone(ex.process(p, strip=True, force=True)["error"])

    def test_in_place_keeps_a_backup(self):
        p = self.put("a.jpg", make_jpeg())
        original = slurp(p)
        res = ex.process(p, strip=True, in_place=True)
        self.assertEqual(res["output"], p)
        self.assertEqual(slurp(p + ".orig"), original)
        self.assertEqual(ex.assess(ex.analyze(slurp(p))[1])[0], "NONE")

    def test_in_place_without_backup(self):
        p = self.put("a.jpg", make_jpeg())
        ex.process(p, strip=True, in_place=True, backup=False)
        self.assertEqual(os.listdir(self.d), ["a.jpg"])

    def test_temp_files_never_left_behind(self):
        p = self.put("a.jpg", make_jpeg())
        ex.process(p, strip=True)
        self.assertEqual([n for n in os.listdir(self.d) if n.startswith(".exifstrip-")], [])

    def test_unsupported_and_broken_files_become_errors(self):
        txt = self.put("notes.jpg", b"this is not an image")
        res = ex.process(txt)
        self.assertIn("unsupported", res["error"])
        broken = self.put("b.jpg", make_jpeg()[:40])
        self.assertIsNotNone(ex.process(broken, strip=True)["error"])
        self.assertFalse(os.path.exists(os.path.join(self.d, "b.clean.jpg")))

    def test_missing_file(self):
        self.assertIsNotNone(ex.process(os.path.join(self.d, "nope.jpg"))["error"])

    def test_oversized_file_refused(self):
        p = self.put("big.jpg", make_jpeg())
        old = ex.MAX_FILE
        ex.MAX_FILE = 10
        try:
            self.assertIn("larger than", ex.process(p)["error"])
        finally:
            ex.MAX_FILE = old

    def test_read_only_output_dir_error_is_reported(self):
        p = self.put("a.jpg", make_jpeg())
        locked = os.path.join(self.d, "locked")
        os.makedirs(locked)
        os.chmod(locked, 0o500)
        try:
            res = ex.process(p, strip=True, outdir=locked)
            self.assertIsNotNone(res["error"])
        finally:
            os.chmod(locked, 0o700)


def run_main(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ex.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(Base):
    def test_report_exit_codes(self):
        dirty = self.put("dirty.jpg", make_jpeg())
        clean = self.put("clean.jpg", make_jpeg(exif=False))
        code, out, _ = run_main(dirty)
        self.assertEqual(code, 1)
        self.assertIn("metadata risk: HIGH", out)
        self.assertIn("GPS location", out)
        self.assertEqual(run_main(clean)[0], 0)

    def test_low_risk_alone_does_not_fail(self):
        p = self.put("sw.jpg", make_jpeg(gps=None, serial=None, make="", model="", taken="", orientation=None))
        code, out, _ = run_main(p)
        self.assertEqual(code, 0)
        self.assertIn("metadata risk: LOW", out)
        self.assertIn("software: EditorPro 1.0", out)

    def test_strip_flow_and_json(self):
        p = self.put("a.jpg", make_jpeg())
        code, out, _ = run_main(p, "--strip", "--json")
        data = json.loads(out)
        self.assertEqual((code, data[0]["risk"], os.path.basename(data[0]["output"])), (0, "HIGH", "a.clean.jpg"))
        self.assertNotIn("meta", data[0])
        self.assertEqual(run_main(os.path.join(self.d, "a.clean.jpg"))[0], 0)

    def test_output_dir_implies_strip(self):
        p = self.put("a.jpg", make_jpeg())
        out_dir = os.path.join(self.d, "clean-copies")
        code, _, _ = run_main(p, "-o", out_dir)
        self.assertEqual(code, 0)
        self.assertEqual(os.listdir(out_dir), ["a.clean.jpg"])

    def test_in_place_flag(self):
        p = self.put("a.jpg", make_jpeg())
        self.assertEqual(run_main(p, "--in-place")[0], 0)
        self.assertTrue(os.path.exists(p + ".orig"))
        self.assertEqual(run_main(p, "--in-place", "-o", self.d)[0], 2)

    def test_folders_need_recursive(self):
        self.put("sub/a.jpg", make_jpeg())
        self.put("sub/deeper/b.png", make_png())
        self.put("sub/readme.txt", b"hello")
        code, _, err = run_main(os.path.join(self.d, "sub"))
        self.assertEqual(code, 2)
        self.assertIn("--recursive", err)
        code, out, _ = run_main(os.path.join(self.d, "sub"), "-r", "--json")
        self.assertEqual(sorted(os.path.basename(r["path"]) for r in json.loads(out)), ["a.jpg", "b.png"])

    def test_recursive_skips_its_own_clean_copies(self):
        self.put("a.jpg", make_jpeg())
        run_main(self.d, "-r", "--strip")
        _, out, _ = run_main(self.d, "-r", "--json")
        self.assertEqual([os.path.basename(r["path"]) for r in json.loads(out)], ["a.jpg"])

    def test_missing_path(self):
        self.assertEqual(run_main(os.path.join(self.d, "nope.jpg"))[0], 2)

    def test_strip_failure_exit_code(self):
        good = self.put("a.jpg", make_jpeg())
        bad = self.put("b.jpg", b"not an image")
        self.assertEqual(run_main(good, bad, "--strip")[0], 1)

    def test_drop_orientation_flag(self):
        p = self.put("a.jpg", make_jpeg(orientation=6))
        run_main(p, "--strip", "--drop-orientation")
        self.assertNotIn("exif", ex.analyze(slurp(os.path.join(self.d, "a.clean.jpg")))[1])

    def test_report_never_modifies_files(self):
        p = self.put("a.jpg", make_jpeg())
        before = os.stat(p).st_mtime_ns
        run_main(p, "--json")
        self.assertEqual(os.stat(p).st_mtime_ns, before)
        self.assertEqual(os.listdir(self.d), ["a.jpg"])


if __name__ == "__main__":
    unittest.main()
