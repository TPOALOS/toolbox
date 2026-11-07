#!/usr/bin/env python3
"""hashguard - simple file integrity monitor.

Stdlib only.
  hashguard init  <dir> -o manifest.json   record hashes of every file
  hashguard check <dir> -m manifest.json   report modified / new / missing files

Exit code 0 = no changes, 1 = changes found, 2 = usage error.
Use it to notice unexpected changes in config folders, web roots, or backups.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import sys

ALGOS = ("sha256", "sha512", "sha1", "md5")
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
CHUNK = 1024 * 1024


def hash_file(path, algo="sha256"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def snapshot(root, algo="sha256", ignore=()):
    """Return {relative_path: {"hash": ..., "size": ...}} for all files under root."""
    result = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g) for g in ignore):
                continue
            if os.path.islink(path):
                continue
            try:
                result[rel] = {"hash": hash_file(path, algo), "size": os.path.getsize(path)}
            except OSError:
                continue
    return result


def compare(old, new):
    """Compare two snapshots. Returns dict with modified, new, missing (sorted lists)."""
    modified = sorted(p for p in old if p in new and old[p]["hash"] != new[p]["hash"])
    added = sorted(p for p in new if p not in old)
    missing = sorted(p for p in old if p not in new)
    return {"modified": modified, "new": added, "missing": missing}


def write_manifest(path, snap, algo):
    with open(path, "w") as f:
        json.dump({"algo": algo, "files": snap}, f, indent=2, sort_keys=True)


def read_manifest(path):
    with open(path) as f:
        data = json.load(f)
    if "algo" not in data or "files" not in data or data["algo"] not in ALGOS:
        raise ValueError("not a valid hashguard manifest")
    return data


def main(argv=None):
    ap = argparse.ArgumentParser(description="Simple file integrity monitor.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="create a manifest")
    p_init.add_argument("dir")
    p_init.add_argument("-o", "--output", default="manifest.json")
    p_init.add_argument("--algo", choices=ALGOS, default="sha256")
    p_init.add_argument("--ignore", action="append", default=[], help="glob to skip (repeatable)")

    p_check = sub.add_parser("check", help="compare a folder against a manifest")
    p_check.add_argument("dir")
    p_check.add_argument("-m", "--manifest", default="manifest.json")
    p_check.add_argument("--ignore", action="append", default=[], help="glob to skip (repeatable)")

    args = ap.parse_args(argv)

    if not os.path.isdir(args.dir):
        print(f"error: not a folder: {args.dir}", file=sys.stderr)
        return 2

    if args.cmd == "init":
        # never hash the manifest itself
        ignore = list(args.ignore) + [os.path.basename(args.output)]
        snap = snapshot(args.dir, args.algo, ignore)
        write_manifest(args.output, snap, args.algo)
        print(f"Recorded {len(snap)} file(s) with {args.algo} -> {args.output}")
        return 0

    try:
        manifest = read_manifest(args.manifest)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"error: cannot read manifest: {e}", file=sys.stderr)
        return 2

    ignore = list(args.ignore) + [os.path.basename(args.manifest)]
    current = snapshot(args.dir, manifest["algo"], ignore)
    diff = compare(manifest["files"], current)
    total = sum(len(v) for v in diff.values())
    for label in ("modified", "new", "missing"):
        for p in diff[label]:
            print(f"{label.upper():<9} {p}")
    print(f"\n{total} change(s) found." if total else "No changes.")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
