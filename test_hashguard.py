import hashlib
import os
import tempfile
import unittest

import hashguard


def write(root, rel, data):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return path


class HashTests(unittest.TestCase):
    def test_hash_matches_hashlib(self):
        with tempfile.TemporaryDirectory() as d:
            p = write(d, "a.txt", b"hello")
            self.assertEqual(hashguard.hash_file(p), hashlib.sha256(b"hello").hexdigest())
            self.assertEqual(hashguard.hash_file(p, "md5"), hashlib.md5(b"hello").hexdigest())

    def test_large_file_chunked(self):
        with tempfile.TemporaryDirectory() as d:
            data = b"x" * (hashguard.CHUNK * 2 + 123)
            p = write(d, "big.bin", data)
            self.assertEqual(hashguard.hash_file(p), hashlib.sha256(data).hexdigest())


class SnapshotTests(unittest.TestCase):
    def test_snapshot_relative_paths_and_skips(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.txt", b"1")
            write(d, "sub/b.txt", b"2")
            write(d, ".git/config", b"ignored")
            snap = hashguard.snapshot(d)
            self.assertEqual(sorted(snap), ["a.txt", "sub/b.txt"])
            self.assertEqual(snap["a.txt"]["size"], 1)

    def test_ignore_glob(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.txt", b"1")
            write(d, "a.log", b"2")
            snap = hashguard.snapshot(d, ignore=["*.log"])
            self.assertEqual(list(snap), ["a.txt"])


class CompareTests(unittest.TestCase):
    def test_detects_all_change_types(self):
        old = {
            "same": {"hash": "1", "size": 1},
            "changed": {"hash": "2", "size": 1},
            "gone": {"hash": "3", "size": 1},
        }
        new = {
            "same": {"hash": "1", "size": 1},
            "changed": {"hash": "9", "size": 1},
            "fresh": {"hash": "4", "size": 1},
        }
        self.assertEqual(
            hashguard.compare(old, new),
            {"modified": ["changed"], "new": ["fresh"], "missing": ["gone"]},
        )


class CliTests(unittest.TestCase):
    def test_init_then_check_flow(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as m:
            write(d, "a.txt", b"one")
            write(d, "b.txt", b"two")
            manifest = os.path.join(m, "manifest.json")
            self.assertEqual(hashguard.main(["init", d, "-o", manifest]), 0)
            self.assertEqual(hashguard.main(["check", d, "-m", manifest]), 0)

            write(d, "a.txt", b"CHANGED")
            os.remove(os.path.join(d, "b.txt"))
            write(d, "c.txt", b"new")
            self.assertEqual(hashguard.main(["check", d, "-m", manifest]), 1)

    def test_manifest_inside_folder_is_not_hashed(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "a.txt", b"one")
            manifest = os.path.join(d, "manifest.json")
            hashguard.main(["init", d, "-o", manifest])
            data = hashguard.read_manifest(manifest)
            self.assertEqual(list(data["files"]), ["a.txt"])
            self.assertEqual(hashguard.main(["check", d, "-m", manifest]), 0)

    def test_bad_inputs_return_2(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(hashguard.main(["check", d, "-m", os.path.join(d, "nope.json")]), 2)
            self.assertEqual(hashguard.main(["init", os.path.join(d, "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
