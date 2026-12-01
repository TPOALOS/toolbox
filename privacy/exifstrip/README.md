# exifstrip

**See what your photos give away, and remove it before you share them.** Every photo from a phone carries hidden
metadata: the GPS position where it was taken (often your home), the camera and its serial number, your name, the exact
time, a small thumbnail. exifstrip shows what is inside a JPEG or PNG and writes a clean copy.

It keeps what the picture needs (colour profile, and the rotation so photos do not turn sideways), never touches the
original unless you ask, and never uploads anything. One file, standard library only.

```
$ exifstrip IMG_2041.jpg screenshot.png
IMG_2041.jpg  [JPEG, 473 B]  metadata risk: HIGH
   - GPS location: 41.00820, 28.97840, altitude 35 m
   - camera serial number present
   - camera: Acme PhotoMax 9
   - owner name: Jane Doe
   - date and time taken: 2026:11:08 14:03:11
   - embedded thumbnail (can show the uncropped original)
   - software: EditorPro 1.0
screenshot.png  [PNG, 128 B]  metadata risk: MEDIUM
   - text chunks: Author, Comment

$ exifstrip IMG_2041.jpg --strip
...
   => cleaned copy: IMG_2041.clean.jpg (296 B smaller)

$ exifstrip IMG_2041.clean.jpg
IMG_2041.clean.jpg  [JPEG, 177 B]  metadata risk: NONE
```

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=privacy/exifstrip          # or copy exifstrip.py
exifstrip photo.jpg                          # report only; exit 1 if it holds location, camera or author data
exifstrip photo.jpg --strip                  # writes photo.clean.jpg next to it
exifstrip ~/Pictures/to-share -r -o ~/Pictures/clean          # a whole folder into another folder
exifstrip photo.jpg --in-place               # replace the file (a photo.jpg.orig backup is kept)
exifstrip photo.jpg --json
```

Use the report mode as a gate before you publish: it exits `1` when anything at `HIGH` or `MEDIUM` is found.

## What it finds and removes

| Risk | Items |
|---|---|
| HIGH | GPS position and altitude, camera and lens serial numbers |
| MEDIUM | camera make and model, owner / artist / copyright names, the time taken, embedded thumbnail, XMP and IPTC blocks, comments, PNG text chunks, extra bytes hidden after the end of the image |
| LOW | the editing software, PNG modification time |

- **JPEG:** removes EXIF, XMP, IPTC / Photoshop blocks, comments and every other application block. It **keeps** the JFIF
  header, the ICC colour profile and the Adobe colour marker, and rewrites a tiny EXIF block holding only the rotation
  (`--drop-orientation` removes that too). The picture data itself is copied byte for byte, so there is no re-encoding and no
  quality loss.
- **PNG:** removes `tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME` chunks and anything appended after the image. The other chunks are
  copied unchanged with their checksums.
- Every cleaned file is **re-read and verified** to hold no remaining metadata before it is written, and writes are atomic.

Exit codes: report mode `0` clean, `1` metadata found; strip mode `0` success, `1` a file could not be cleaned; `2` usage error.

## Limits

Only JPEG and PNG are handled (not HEIC, WebP, TIFF or video). Metadata that is *drawn into* the picture (a street sign, a
reflection, a face) is not metadata and stays. File names and the file system's own dates are not part of the file and are
not touched. Malformed files are reported as errors, never crashed on.

## Tests

```bash
python3 -m unittest -v
```

Tests build synthetic JPEG and PNG files at runtime; there are no real photos in this repository.

## License

MIT (c) TPOALOS

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [secretscan](https://github.com/TPOALOS/toolbox/tree/main/privacy/secretscan) · [githook-guard](https://github.com/TPOALOS/toolbox/tree/main/privacy/githook-guard) · [gitidentity-audit](https://github.com/TPOALOS/toolbox/tree/main/privacy/gitidentity-audit) · [all tools](https://github.com/TPOALOS/toolbox)
