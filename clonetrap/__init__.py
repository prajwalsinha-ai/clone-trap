"""clone-trap: make AI cloning of your own app slower and more expensive.

Plants harmless decoys, optionally weaves unreachable decoy code into
real source files between markers, parses shipped binary headers so
audit knows what an agent can read, and proves with hashes that real
files were not changed. Standard library only.
"""
from .audit import audit, iter_files, scan_secrets
from .binary import inspect_bytes, inspect_file
from .constants import DECOY_DIR, MANIFEST, VERSION, WEAVE_END, WEAVE_START
from .core import doctor, estimate, harden, protect, remove, report, \
    setup, weave_status
from .formats import FORMATS, detect, format_for_magic, format_for_name, \
    list_formats
from .manifest import hashes, load_manifest, verify
from .weave import strip_weave

__all__ = ["audit", "scan_secrets", "iter_files", "inspect_bytes",
           "inspect_file", "doctor", "estimate", "harden", "protect",
           "remove", "report", "setup", "weave_status", "FORMATS",
           "detect", "format_for_magic", "format_for_name", "list_formats",
           "hashes", "load_manifest", "verify", "strip_weave",
           "DECOY_DIR", "MANIFEST", "VERSION", "WEAVE_END", "WEAVE_START"]
