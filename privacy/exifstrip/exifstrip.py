#!/usr/bin/env python3
"""exifstrip - see what your photos give away, and remove it before you share them.

Photos carry hidden metadata: the GPS position where you took them (often your home), the
camera and its serial number, your name, the time, an embedded thumbnail. exifstrip shows what is
inside a JPEG or PNG and writes a clean copy. It keeps what the picture needs (colour profile and
the rotation, so photos are not suddenly sideways) and never touches the original unless you ask.
Standard library only; nothing is uploaded. Exit codes: report mode 0 = clean, 1 = metadata found;
strip mode 0 = success, 1 = a file could not be cleaned; 2 = usage error.
"""
import argparse
import json
import os
import struct
import sys
import tempfile
import zlib

__version__ = "1.0.0"

MAX_FILE = 200 * 1024 * 1024
JPEG_EXT, PNG_EXT = (".jpg", ".jpeg", ".jpe"), (".png",)
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_STRIP = (b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME")
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
MAX_IFD_ENTRIES = 1000
EXIF_TAGS = {0x010F: "make", 0x0110: "model", 0x0131: "software", 0x0132: "datetime", 0x013B: "artist",
             0x8298: "copyright", 0x0112: "orientation"}
EXIF_SUB_TAGS = {0x9003: "datetime_original", 0xA430: "owner", 0xA431: "serial", 0xA434: "lens", 0xA435: "lens_serial",
                 0xC62F: "serial"}
RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


class ImageError(ValueError):
    pass


# --------------------------------------------------------------------- EXIF

def _read_ifd(tiff, offset, endian, names, depth=0):
    """Tag values of one IFD (bounds-checked; malformed data raises ImageError). Returns (values, next_ifd_offset)."""
    if offset < 8 or offset + 2 > len(tiff):
        raise ImageError("EXIF directory is out of range")
    (count,) = struct.unpack(endian + "H", tiff[offset:offset + 2])
    if count > MAX_IFD_ENTRIES:
        raise ImageError("EXIF directory is implausibly large")
    end = offset + 2 + 12 * count
    if end + 4 > len(tiff):
        raise ImageError("EXIF directory is truncated")
    values = {}
    for i in range(count):
        base = offset + 2 + 12 * i
        tag, typ, n = struct.unpack(endian + "HHI", tiff[base:base + 8])
        size = TYPE_SIZE.get(typ)
        if size is None or n > 0x100000:
            continue
        total = size * n
        if total <= 4:
            raw = tiff[base + 8:base + 8 + total]
        else:
            (off,) = struct.unpack(endian + "I", tiff[base + 8:base + 12])
            if off + total > len(tiff):
                continue
            raw = tiff[off:off + total]
        if typ == 2:
            values[tag] = raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
        elif typ == 3:
            values[tag] = struct.unpack(endian + "%dH" % n, raw)
        elif typ == 4:
            values[tag] = struct.unpack(endian + "%dI" % n, raw)
        elif typ == 5:
            values[tag] = tuple(struct.unpack(endian + "II", raw[j:j + 8]) for j in range(0, total, 8))
        else:
            values[tag] = raw
    (nxt,) = struct.unpack(endian + "I", tiff[end:end + 4])
    return values, nxt


def _gps_degrees(rationals, ref):
    try:
        deg = sum(num / den / (60 ** i) for i, (num, den) in enumerate(rationals[:3]))
    except ZeroDivisionError:
        return None
    return -deg if ref in ("S", "W") else deg


def parse_exif(tiff):
    """Interesting metadata from a TIFF/EXIF block -> dict. Raises ImageError for malformed blocks."""
    if len(tiff) < 8 or tiff[:2] not in (b"II", b"MM"):
        raise ImageError("not an EXIF block")
    endian = "<" if tiff[:2] == b"II" else ">"
    (magic, ifd0) = struct.unpack(endian + "HI", tiff[2:8])
    if magic != 42:
        raise ImageError("bad TIFF header")
    meta = {}
    main, nxt = _read_ifd(tiff, ifd0, endian, EXIF_TAGS)
    for tag, name in EXIF_TAGS.items():
        if tag in main:
            meta[name] = main[tag]
    meta["thumbnail"] = bool(nxt)
    for pointer, table in ((0x8769, EXIF_SUB_TAGS), (0x8825, None)):
        if pointer in main and isinstance(main[pointer], tuple):
            try:
                sub, _ = _read_ifd(tiff, main[pointer][0], endian, table)
            except ImageError:
                continue
            if table is None:
                lat = _gps_degrees(sub.get(2, ()), sub.get(1, ""))
                lon = _gps_degrees(sub.get(4, ()), sub.get(3, ""))
                if lat is not None and lon is not None:
                    alt = sub.get(6)
                    meta["gps"] = {"lat": round(lat, 6), "lon": round(lon, 6),
                                   "altitude": round(alt[0][0] / alt[0][1], 1) if alt and alt[0][1] else None}
                elif sub:
                    meta["gps"] = {"lat": None, "lon": None, "altitude": None}
            else:
                for tag, name in table.items():
                    if tag in sub and sub[tag]:
                        meta[name] = sub[tag]
    return meta


def minimal_orientation_exif(orientation):
    """A tiny APP1 segment holding only the rotation, so stripped photos still display upright."""
    tiff = b"MM\x00\x2a" + struct.pack(">IH", 8, 1) + struct.pack(">HHIHH", 0x0112, 3, 1, orientation, 0) + struct.pack(">I", 0)
    payload = b"Exif\x00\x00" + tiff
    return b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload


# --------------------------------------------------------------------- JPEG

def parse_jpeg(data):
    """-> (segments, scan_start). segments: list of (marker, payload) before the image data."""
    if data[:2] != b"\xff\xd8":
        raise ImageError("not a JPEG file")
    pos, segments = 2, []
    while True:
        if pos + 2 > len(data):
            raise ImageError("truncated JPEG (no image data)")
        if data[pos] != 0xFF:
            raise ImageError("corrupt JPEG (expected a marker at byte %d)" % pos)
        while pos < len(data) and data[pos] == 0xFF:  # fill bytes
            pos += 1
        marker = data[pos]
        if marker == 0xDA or marker == 0xD9:
            return segments, pos - 1
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            pos += 1
            continue
        if pos + 3 > len(data):
            raise ImageError("truncated JPEG")
        (length,) = struct.unpack(">H", data[pos + 1:pos + 3])
        if length < 2 or pos + 1 + length > len(data):
            raise ImageError("corrupt JPEG (bad segment length)")
        segments.append((marker, data[pos + 3:pos + 1 + length]))
        pos += 1 + length


def analyze_jpeg(data):
    segments, _ = parse_jpeg(data)
    meta = {}
    for marker, payload in segments:
        if marker == 0xE1 and payload.startswith(b"Exif\x00\x00") and "exif" not in meta:
            meta["exif"] = True
            try:
                meta.update(parse_exif(payload[6:]))
            except ImageError as exc:
                meta["exif_error"] = str(exc)
        elif marker == 0xE1 and payload.startswith(b"http://ns.adobe.com/xap/"):
            meta["xmp"] = True
        elif marker == 0xED:
            meta["iptc"] = True
        elif marker == 0xFE:
            meta["comment"] = True
        elif marker == 0xE2 and payload.startswith(b"ICC_PROFILE"):
            meta["icc_profile"] = True
    return meta


def _keep_segment(marker, payload):
    if marker == 0xE0:  # JFIF
        return True
    if marker == 0xE2:
        return payload.startswith(b"ICC_PROFILE\x00")
    if marker == 0xEE:
        return payload.startswith(b"Adobe")
    return not (0xE1 <= marker <= 0xEF or marker == 0xFE)  # everything structural (quantisation, frame, Huffman ...)


def strip_jpeg(data, keep_orientation=True):
    segments, scan_start = parse_jpeg(data)
    orientation = None
    for marker, payload in segments:
        if marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
            try:
                orientation = parse_exif(payload[6:]).get("orientation", (None,))[0]
            except (ImageError, TypeError, IndexError):
                orientation = None
            break
    out, inserted = [b"\xff\xd8"], False
    extra = minimal_orientation_exif(orientation) if keep_orientation and orientation and orientation != 1 else b""
    for marker, payload in segments:
        if not _keep_segment(marker, payload):
            continue
        out.append(b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload)
        if marker == 0xE0 and extra and not inserted:
            out.append(extra)
            inserted = True
    if extra and not inserted:
        out.insert(1, extra)
    out.append(data[scan_start:])
    return b"".join(out)


# ---------------------------------------------------------------------- PNG

def png_chunks(data):
    if data[:8] != PNG_SIG:
        raise ImageError("not a PNG file")
    pos, chunks = 8, []
    while pos + 12 <= len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if end > len(data):
            raise ImageError("truncated PNG chunk %r" % ctype)
        chunks.append((ctype, data[pos + 8:pos + 8 + length], data[pos:end]))
        pos = end
        if ctype == b"IEND":
            return chunks, data[pos:]
    raise ImageError("PNG has no IEND chunk")


def analyze_png(data):
    chunks, trailing = png_chunks(data)
    meta = {}
    for ctype, payload, _ in chunks:
        if ctype in (b"tEXt", b"zTXt", b"iTXt"):
            keyword = payload.split(b"\x00", 1)[0].decode("latin-1", "replace")
            meta.setdefault("text_chunks", []).append(keyword)
            if keyword.startswith("XML:com.adobe.xmp"):
                meta["xmp"] = True
        elif ctype == b"eXIf":
            meta["exif"] = True
            try:
                meta.update(parse_exif(payload))
            except ImageError as exc:
                meta["exif_error"] = str(exc)
        elif ctype == b"tIME":
            meta["modified_time"] = True
    if trailing:
        meta["trailing_data"] = len(trailing)
    return meta


def strip_png(data):
    chunks, _trailing = png_chunks(data)
    return PNG_SIG + b"".join(raw for ctype, _p, raw in chunks if ctype not in PNG_STRIP)


# ------------------------------------------------------------------- report

def detect(data, name=""):
    if data[:2] == b"\xff\xd8":
        return "jpeg"
    if data[:8] == PNG_SIG:
        return "png"
    raise ImageError("unsupported file type (only JPEG and PNG are handled)")


def analyze(data):
    kind = detect(data)
    meta = analyze_jpeg(data) if kind == "jpeg" else analyze_png(data)
    return kind, meta


def assess(meta):
    """(risk, [human readable items]) for a metadata dict."""
    items, risk = [], "NONE"

    def note(level, text):
        nonlocal risk
        items.append(text)
        if RANK[level] > RANK[risk]:
            risk = level

    gps = meta.get("gps")
    if gps:
        if gps["lat"] is not None:
            alt = ", altitude %.0f m" % gps["altitude"] if gps.get("altitude") is not None else ""
            note("HIGH", "GPS location: %.5f, %.5f%s" % (gps["lat"], gps["lon"], alt))
        else:
            note("HIGH", "GPS block present")
    for key, label in (("serial", "camera serial number"), ("lens_serial", "lens serial number")):
        if meta.get(key):
            note("HIGH", "%s present" % label)
    camera = " ".join(str(meta[k]) for k in ("make", "model") if meta.get(k))
    if camera:
        note("MEDIUM", "camera: %s" % camera)
    for key, label in (("owner", "owner name"), ("artist", "artist / author"), ("copyright", "copyright text")):
        if meta.get(key):
            note("MEDIUM", "%s: %s" % (label, meta[key]))
    when = meta.get("datetime_original") or meta.get("datetime")
    if when:
        note("MEDIUM", "date and time taken: %s" % when)
    if meta.get("thumbnail"):
        note("MEDIUM", "embedded thumbnail (can show the uncropped original)")
    for key, label in (("xmp", "XMP metadata block"), ("iptc", "IPTC / Photoshop block"), ("comment", "comment field")):
        if meta.get(key):
            note("MEDIUM", label)
    if meta.get("text_chunks"):
        note("MEDIUM", "text chunks: %s" % ", ".join(sorted(set(meta["text_chunks"]))))
    if meta.get("trailing_data"):
        note("MEDIUM", "%d bytes of extra data after the end of the image" % meta["trailing_data"])
    if meta.get("software"):
        note("LOW", "software: %s" % meta["software"])
    if meta.get("modified_time"):
        note("LOW", "modification time stamp")
    if meta.get("exif_error"):
        note("LOW", "damaged EXIF block (%s)" % meta["exif_error"])
    return risk, items


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return "%d B" % n if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1000.0


def clean_name(path, outdir=None):
    base, ext = os.path.splitext(os.path.basename(path))
    return os.path.join(outdir or os.path.dirname(os.path.abspath(path)), "%s.clean%s" % (base, ext))


def write_atomic(path, data, overwrite=False):
    directory = os.path.dirname(os.path.abspath(path))
    if os.path.exists(path) and not overwrite:
        raise FileExistsError(path)
    fd, tmp = tempfile.mkstemp(prefix=".exifstrip-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        mode = os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o644
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def process(path, strip=False, outdir=None, in_place=False, backup=True, force=False, keep_orientation=True):
    """Analyse (and optionally clean) one file. Returns a result dict; never raises for bad images."""
    res = {"path": path, "format": None, "size": None, "risk": "NONE", "items": [], "output": None, "error": None}
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE:
            raise ImageError("file is larger than %s" % human_size(MAX_FILE))
        with open(path, "rb") as fh:
            data = fh.read()
        res["size"] = size
        kind, meta = analyze(data)
        res["format"] = kind
        res["risk"], res["items"] = assess(meta)
        res["meta"] = meta
        if not strip:
            return res
        cleaned = strip_jpeg(data, keep_orientation) if kind == "jpeg" else strip_png(data)
        again = analyze(cleaned)[1]
        leftovers = assess(again)[1]
        if leftovers:
            raise ImageError("metadata still present after cleaning: %s" % "; ".join(leftovers))
        if in_place:
            if backup:
                write_atomic(path + ".orig", data, overwrite=force)
            write_atomic(path, cleaned, overwrite=True)
            res["output"] = path
        else:
            target = clean_name(path, outdir)
            write_atomic(target, cleaned, overwrite=force)
            res["output"] = target
        res["saved_bytes"] = len(data) - len(cleaned)
    except FileExistsError as exc:
        res["error"] = "%s already exists (use --force to overwrite)" % exc
    except (ImageError, OSError) as exc:
        res["error"] = str(exc)
    return res


def collect(paths, recursive):
    files = []
    for p in paths:
        if os.path.isdir(p):
            if not recursive:
                raise ValueError("%s is a folder; add --recursive to include its images" % p)
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                for n in sorted(names):
                    if n.lower().endswith(JPEG_EXT + PNG_EXT) and ".clean." not in n.lower():
                        files.append(os.path.join(root, n))
        elif os.path.exists(p):
            files.append(p)
        else:
            raise ValueError("no such file: %s" % p)
    return files


def main(argv=None):
    ap = argparse.ArgumentParser(description="Show and remove hidden metadata (GPS, camera, owner) in JPEG and PNG photos.")
    ap.add_argument("paths", nargs="+", help="image files or folders (folders need --recursive)")
    ap.add_argument("--strip", action="store_true", help="write a cleaned copy (NAME.clean.jpg); originals are not touched")
    ap.add_argument("-o", "--output-dir", help="write cleaned copies here instead of next to the originals")
    ap.add_argument("--in-place", action="store_true", help="replace the original (a NAME.orig backup is kept)")
    ap.add_argument("--no-backup", action="store_true", help="with --in-place: do not keep a .orig backup")
    ap.add_argument("--force", action="store_true", help="overwrite existing cleaned copies / backups")
    ap.add_argument("--drop-orientation", action="store_true", help="also remove the rotation flag (photos may appear sideways)")
    ap.add_argument("-r", "--recursive", action="store_true", help="look inside folders")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    if (args.in_place or args.output_dir) and not args.strip:
        args.strip = True
    if args.in_place and args.output_dir:
        print("exifstrip: use either --in-place or --output-dir", file=sys.stderr)
        return 2
    try:
        files = collect(args.paths, args.recursive)
        if args.output_dir:
            os.makedirs(args.output_dir, exist_ok=True)
    except (ValueError, OSError) as exc:
        print("exifstrip: %s" % exc, file=sys.stderr)
        return 2
    results = [process(f, args.strip, args.output_dir, args.in_place, not args.no_backup, args.force,
                       not args.drop_orientation) for f in files]
    if args.json:
        print(json.dumps([{k: v for k, v in r.items() if k != "meta"} for r in results], indent=2))
    else:
        for r in results:
            if r["error"]:
                print("%s\n   ERROR: %s" % (r["path"], r["error"]))
                continue
            print("%s  [%s, %s]  metadata risk: %s" % (r["path"], r["format"].upper(), human_size(r["size"]), r["risk"]))
            for item in r["items"]:
                print("   - %s" % item)
            if r["output"]:
                print("   => cleaned copy: %s (%s smaller)" % (r["output"], human_size(max(0, r.get("saved_bytes", 0)))))
        if not results:
            print("no images found")
    if args.strip:
        return 1 if any(r["error"] for r in results) else 0
    return 1 if any(r["error"] or r["risk"] in ("HIGH", "MEDIUM") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
