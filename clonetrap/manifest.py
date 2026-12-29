"""Integrity manifest: hashes of real files, decoys and itself."""
import hashlib
import hmac
import json
from pathlib import Path

from .audit import iter_files
from .constants import MANIFEST, VERSION
from .weave import strip_weave


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def hashes(root):
    root = Path(root)
    return {str(p.relative_to(root)): sha256_bytes(p.read_bytes())
            for p in iter_files(root)}


def manifest_digest(manifest):
    body = {k: v for k, v in manifest.items() if k != "integrity"}
    return sha256_bytes(json.dumps(body, sort_keys=True).encode())


def write_manifest(root, manifest):
    manifest["integrity"] = manifest_digest(manifest)
    (Path(root) / MANIFEST).write_text(json.dumps(manifest, indent=2))
    return manifest


def load_manifest(root):
    p = Path(root) / MANIFEST
    if not p.exists():
        raise SystemExit("no clone-trap manifest here, run harden first")
    return json.loads(p.read_text())


def verify(root):
    root = Path(root)
    m = load_manifest(root)
    integrity_ok = hmac.compare_digest(m.get("integrity", ""),
                                       manifest_digest(m))
    changed, woven_ok = [], []
    woven = set(m.get("woven_files", []))
    for rel, digest in m["real_file_hashes"].items():
        p = root / rel
        if not p.exists():
            changed.append(rel)
            continue
        if rel in woven:
            stripped = strip_weave(p.read_text(errors="ignore"))
            ok = sha256_bytes(stripped.encode()) == digest or \
                sha256_bytes(stripped.rstrip("\n").encode()) == digest
            (woven_ok if ok else changed).append(rel)
        elif sha256_bytes(p.read_bytes()) != digest:
            changed.append(rel)
    decoy_hashes = m.get("decoy_hashes", {})
    decoys_changed = []
    for rel in m["files"]:
        p = root / rel
        if not p.exists():
            decoys_changed.append(rel)
        elif rel in decoy_hashes and \
                sha256_bytes(p.read_bytes()) != decoy_hashes[rel]:
            decoys_changed.append(rel)
    decoys_present = sum((root / f).exists() for f in m["files"])
    return {"real_files_changed": changed,
            "woven_files_intact": woven_ok,
            "decoys_present": decoys_present,
            "decoys_total": len(m["files"]),
            "decoys_changed_or_missing": decoys_changed,
            "manifest_integrity_ok": integrity_ok,
            "tool_version": m.get("tool_version", VERSION),
            "ok": not changed and not decoys_changed and integrity_ok
                  and decoys_present == len(m["files"])}
