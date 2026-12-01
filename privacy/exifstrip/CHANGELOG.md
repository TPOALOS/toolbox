# Changelog

## 1.0.0

First release.

- Reports GPS, camera, owner, time, thumbnail, XMP/IPTC and PNG text metadata with a risk level
- `--strip` writes a verified clean copy; JPEG picture data is copied byte for byte; colour profile and rotation are kept
- `--in-place` with backup, `--recursive`, `--json`; report mode works as a pre-publish gate
