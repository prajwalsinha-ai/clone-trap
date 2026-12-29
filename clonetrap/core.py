"""Core operations: harden, remove, report, doctor, setup."""
import json
import random
import shutil
import sys
from pathlib import Path

from .audit import audit
from .constants import COMMANDS, DECOY_DIR, MANIFEST, VERSION, WEAVE_START
from .decoys import LANGUAGE_DECOYS, build_decoys
from .formats import list_formats
from .manifest import hashes, load_manifest, sha256_bytes, verify, \
    write_manifest
from .tokens import estimate_tokens
from .weave import WEAVABLE, strip_weave, weave_block, woven_bytes


def protect(root, seed=7, level=3, weave=False):
    """Plant decoys in your own app folder. Alias: harden."""
    root = Path(root)
    if not root.is_dir():
        raise SystemExit(f"not a directory: {root}")
    if not 1 <= int(level) <= 5:
        raise SystemExit("level must be between 1 and 5")
    if (root / MANIFEST).exists():
        raise SystemExit("clone-trap already installed here, run remove first")
    level = int(level)
    before = hashes(root)
    audit_before = audit(root)
    decoys = build_decoys(seed, level)
    files = []
    for rel, text in sorted(decoys.items()):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        files.append(rel)
    woven = []
    if weave:
        r = random.Random(seed + 1000)
        idx = 0
        for rel in sorted(before):
            p = root / rel
            language = WEAVABLE.get(p.suffix.lower())
            if language is None:
                continue
            text = p.read_text(errors="ignore")
            if WEAVE_START in text:
                continue
            if language == "php" and text.rstrip().endswith("?>"):
                # Appending after a closing tag would print as HTML.
                continue
            p.write_text(text.rstrip("\n") + "\n" + weave_block(language, r, idx))
            woven.append(rel)
            idx += 1
            if idx >= level * 8:
                break
    manifest = {
        "version": 3, "tool_version": VERSION, "seed": seed,
        "level": level, "weave": weave, "files": files,
        "decoy_hashes": {rel: sha256_bytes((root / rel).read_bytes())
                         for rel in files},
        "woven_files": woven, "real_file_hashes": before,
        "decoy_languages": sorted(LANGUAGE_DECOYS),
        "audit_before": {"exposure_score": audit_before["exposure_score"],
                         "formats": audit_before["formats"],
                         "binaries": [b.get("file") for b in
                                      audit_before["binaries"]]},
        "note": "Decoys only. Real files untouched unless listed in "
                "woven_files, where only a marked unreachable block was "
                "appended.",
    }
    return write_manifest(root, manifest)


harden = protect


def remove(root):
    root = Path(root)
    m = load_manifest(root)
    restored = []
    for rel in m.get("woven_files", []):
        p = root / rel
        if p.exists():
            p.write_text(strip_weave(p.read_text(errors="ignore")))
            restored.append(rel)
    for f in m["files"]:
        p = root / f
        if p.exists():
            p.unlink()
    shutil.rmtree(root / DECOY_DIR, ignore_errors=True)
    (root / MANIFEST).unlink(missing_ok=True)
    return {"removed": len(m["files"]), "woven_files_restored": restored}


def report(root):
    root = Path(root)
    v = verify(root)
    m = load_manifest(root)
    by_language, decoy_bytes = {}, 0
    for rel in m["files"]:
        p = root / rel
        if not p.exists():
            continue
        size = p.stat().st_size
        decoy_bytes += size
        lang = WEAVABLE.get(p.suffix.lower(), p.suffix.lstrip(".") or "other")
        by_language[lang] = by_language.get(lang, 0) + size
    woven_total = 0
    for rel in m.get("woven_files", []):
        p = root / rel
        if p.exists():
            woven_total += woven_bytes(p.read_text(errors="ignore"))
    total = decoy_bytes + woven_total
    return {**v, "decoy_bytes": decoy_bytes, "woven_bytes": woven_total,
            "decoy_bytes_by_language": dict(sorted(by_language.items())),
            "estimated_extra_tokens": estimate_tokens(total),
            "level": m["level"], "weave": m.get("weave", False),
            "exposure_before": m.get("audit_before", {}).get("exposure_score")}


def estimate(root):
    """Token estimate without requiring a manifest first."""
    root = Path(root)
    if (root / MANIFEST).exists():
        r = report(root)
        return {"installed": True,
                "estimated_extra_tokens": r["estimated_extra_tokens"],
                "decoy_bytes": r["decoy_bytes"]}
    return {"installed": False, "estimated_extra_tokens": 0,
            "note": "run harden first, then report measures the decoys"}


def weave_status(root):
    root = Path(root)
    if not (root / MANIFEST).exists():
        return {"installed": False, "woven_files": []}
    m = load_manifest(root)
    status = []
    for rel in m.get("woven_files", []):
        p = root / rel
        text = p.read_text(errors="ignore") if p.exists() else ""
        status.append({"file": rel, "present": p.exists(),
                       "marker_present": WEAVE_START in text,
                       "woven_bytes": woven_bytes(text)})
    return {"installed": True, "weave": m.get("weave", False),
            "woven_files": status}


def doctor(root="."):
    formats = list_formats()
    return {"tool": "clone-trap", "version": VERSION,
            "python": sys.version.split()[0],
            "formats_supported": formats["formats"],
            "format_count": len(formats["formats"]),
            "binary_formats": formats["binary_formats"],
            "decoy_languages": sorted(LANGUAGE_DECOYS),
            "manifest_present": (Path(root) / MANIFEST).exists(),
            "commands": COMMANDS}


def setup(root="."):
    """Write an MCP config snippet the owner can paste into their agent."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    entry = Path(__file__).resolve().parent.parent / "clone_trap.py"
    cfg = {"mcpServers": {"clone-trap": {
        "command": sys.executable,
        "args": [str(entry), "mcp"]}}}
    out = root / "clone-trap-mcp.json"
    out.write_text(json.dumps(cfg, indent=2))
    return {"written": str(out), "config": cfg}
