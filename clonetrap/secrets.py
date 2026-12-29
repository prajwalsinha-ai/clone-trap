"""Possible-secret pattern scanning. Values are never returned."""
import re

SECRET_PATTERNS = [
    ("openai-style key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("anthropic-style key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("aws access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("gitlab token", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe secret key", re.compile(r"[sr]k_live_[A-Za-z0-9]{16,}")),
    ("google api key", re.compile(r"AIza[A-Za-z0-9_-]{35}")),
    ("private key block", re.compile(r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.")),
    ("password assignment",
     re.compile(r"(?i)(password|passwd|secret)\s*[:=]\s*['\"][^'\"]{4,}")),
    ("database url with password",
     re.compile(r"(?i)(postgres|mysql|mongodb)://[^/\s:]+:[^@\s]+@")),
]


def scan_text(text):
    """Return pattern names found in text. Never returns matched values."""
    return [name for name, pat in SECRET_PATTERNS if pat.search(text)]


def scan_file(path, limit=200_000):
    try:
        text = path.read_text(errors="ignore")[:limit]
    except OSError:
        return []
    return scan_text(text)
