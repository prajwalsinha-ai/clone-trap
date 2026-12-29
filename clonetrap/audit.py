"""Audit a release folder: how easy is this for an agent to clone?"""
from pathlib import Path

from .binary import PARSERS, inspect_bytes
from .constants import DECOY_DIR, ENTRY_NAMES, MANIFEST, SKIP_DIRS
from .formats import TEXT_FORMATS, detect
from .secrets import scan_text

BINARY_READ = 1024 * 1024


def iter_files(root):
    root = Path(root)
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and p.name != MANIFEST:
            yield p


def audit(root):
    root = Path(root)
    if not root.is_dir():
        raise SystemExit(f"not a directory: {root}")
    formats, findings, entries, binaries = {}, [], [], []
    total_bytes = 0
    for p in iter_files(root):
        rel = str(p.relative_to(root))
        try:
            with open(p, "rb") as fh:
                head = fh.read(BINARY_READ)
        except OSError:
            continue
        fmt, source, ext_fmt = detect(p.name, head[:64])
        if ext_fmt in ("safetensors", "electron-asar"):
            fmt, source = ext_fmt, "extension"
        formats[fmt] = formats.get(fmt, 0) + 1
        total_bytes += p.stat().st_size
        if p.name in ENTRY_NAMES:
            entries.append(rel)
        if source == "magic" and ext_fmt not in ("other", fmt, "binary",
                                                 "zip"):
            findings.append({
                "file": rel, "kind": "extension-mismatch",
                "detail": f"named like {ext_fmt} but header says {fmt}"})
        if fmt in PARSERS:
            info = inspect_bytes(head, p.name)
            info["file"] = rel
            binaries.append(info)
            findings.append({"file": rel, "kind": fmt,
                             "detail": _binary_detail(info)})
        if fmt == "source-map":
            findings.append({"file": rel, "kind": "source-map",
                             "detail": "source map shipped, original source "
                                       "is easy to recover"})
        if fmt == "env":
            findings.append({"file": rel, "kind": "env-file",
                             "detail": "env file in release folder"})
        if fmt in TEXT_FORMATS:
            text = head.decode(errors="ignore")
            for name in scan_text(text):
                findings.append({"file": rel, "kind": "possible-secret",
                                 "detail": name + " pattern present "
                                                  "(value not shown)"})
            if "sourceMappingURL" in text:
                findings.append({"file": rel, "kind": "source-map-ref",
                                 "detail": "file points at a source map"})
    protected = (root / MANIFEST).exists()
    score = 100
    score -= min(40, 10 * sum(1 for f in findings
                              if f["kind"] == "possible-secret"))
    score -= min(30, 15 * sum(1 for f in findings
                              if "source-map" in f["kind"]))
    score -= min(10, 5 * len(entries))
    score -= min(10, 5 * sum(1 for f in findings
                             if f["kind"] == "extension-mismatch"))
    if protected:
        score = min(100, score + 25)
    score = max(0, score)
    return {"root": str(root), "files": sum(formats.values()),
            "bytes": total_bytes, "formats": formats,
            "entry_points": entries, "findings": findings,
            "binaries": binaries,
            "clone_trap_installed": protected,
            "exposure_score": score,
            "verdict": ("already hardened" if protected else
                        "easy to clone" if score < 60
                        else "moderate exposure")}


def _binary_detail(info):
    fmt = info.get("format")
    if not info.get("valid"):
        return f"{fmt} header did not parse: {info.get('error', 'unknown')}"
    if fmt == "wasm":
        extra = ", name section present" if info.get("has_name_section") else ""
        return (f"wasm v{info.get('version')}, "
                f"{len(info.get('sections', []))} sections{extra}")
    if fmt == "sqlite":
        return (f"sqlite database, {info.get('database_pages')} pages, "
                "schema is readable")
    if fmt == "electron-asar":
        return (f"asar archive with {info.get('file_count')} files inside, "
                "app source is one extract away")
    if fmt == "android-dex":
        return (f"dex {info.get('version')}, "
                f"{info.get('class_defs')} classes, decompilers read this")
    if fmt in ("elf", "macho", "macho-fat"):
        return f"{fmt} {info.get('machine') or info.get('cpu') or ''} binary".strip()
    if fmt == "pe":
        return f"pe {info.get('kind')} for {info.get('machine')}"
    if fmt == "gguf":
        return (f"gguf model, {info.get('tensor_count')} tensors, "
                f"architecture {info.get('architecture')}")
    if fmt == "safetensors":
        return (f"safetensors model, {info.get('tensor_count')} tensors, "
                f"{info.get('parameter_count')} parameters")
    return f"{fmt} binary shipped"


def scan_secrets(root):
    """Only the possible-secret findings, values never shown."""
    result = audit(root)
    return {"root": result["root"],
            "findings": [f for f in result["findings"]
                         if f["kind"] == "possible-secret"]}
