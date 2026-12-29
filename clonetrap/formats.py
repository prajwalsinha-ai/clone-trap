"""Format detection by extension and by binary header.

Extension alone is easy to fool by renaming a file, so audit also reads
the first bytes of every file and checks magic numbers. The parsers in
binary.py then pull real fields out of those headers.
"""
from pathlib import Path

FORMATS = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".jsx": "javascript", ".html": "html", ".css": "css", ".json": "json",
    ".map": "source-map", ".wasm": "wasm", ".sqlite": "sqlite",
    ".db": "sqlite", ".asar": "electron-asar", ".gguf": "gguf",
    ".safetensors": "safetensors", ".onnx": "onnx", ".pt": "pytorch",
    ".pth": "pytorch", ".bin": "binary", ".dex": "android-dex",
    ".apk": "android-apk", ".jar": "java-archive", ".elf": "elf",
    ".so": "elf", ".dll": "pe", ".exe": "pe", ".dylib": "macho",
    ".php": "php", ".rb": "ruby", ".go": "go", ".rs": "rust",
    ".java": "java", ".kt": "kotlin", ".swift": "swift", ".c": "c",
    ".cpp": "cpp", ".h": "c-header", ".sql": "sql", ".graphql": "graphql",
    ".env": "env", ".md": "docs", ".yml": "config", ".yaml": "config",
    ".toml": "config", ".ini": "config", ".zip": "zip", ".gz": "gzip",
    ".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg",
}

TEXT_FORMATS = {"python", "javascript", "typescript", "php", "ruby", "go",
                "rust", "java", "kotlin", "swift", "c", "cpp", "json",
                "config", "env", "html", "css", "sql", "graphql", "docs"}

BINARY_FORMATS = {"wasm", "sqlite", "electron-asar", "gguf", "safetensors",
                  "android-dex", "elf", "pe", "macho"}

# Magic prefixes mapped to a format name. Order matters only where one
# magic is a prefix of another, which is not the case here.
MAGICS = [
    (b"\x00asm", "wasm"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"dex\n", "android-dex"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"GGUF", "gguf"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xca\xfe\xba\xbe", "macho-fat"),
    (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
]


def format_for_name(name):
    p = Path(name)
    if p.name == ".env" or p.name.startswith(".env."):
        return "env"
    return FORMATS.get(p.suffix.lower(), "other")


def format_for_magic(head):
    """Format implied by the leading bytes, or None if no magic matches."""
    for magic, fmt in MAGICS:
        if head.startswith(magic):
            return fmt
    return None


def detect(path, head=None):
    """Return (format, source, extension_format).

    source is "magic" when the header decided, "extension" otherwise.
    safetensors and ASAR have no fixed magic, so they are detected by
    extension and then confirmed by their parsers in binary.py.
    """
    ext_fmt = format_for_name(path)
    if head is None:
        try:
            with open(path, "rb") as fh:
                head = fh.read(64)
        except OSError:
            head = b""
    magic_fmt = format_for_magic(head)
    if magic_fmt:
        # A zip based archive keeps its more specific extension name.
        if magic_fmt == "zip" and ext_fmt in ("android-apk", "java-archive",
                                              "pytorch"):
            return ext_fmt, "magic", ext_fmt
        return magic_fmt, "magic", ext_fmt
    return ext_fmt, "extension", ext_fmt


def list_formats():
    return {"formats": sorted(set(FORMATS.values()) |
                               {"macho-fat"}),
            "extensions": dict(sorted(FORMATS.items())),
            "binary_formats": sorted(BINARY_FORMATS),
            "magic_signatures": [fmt for _, fmt in MAGICS]}
