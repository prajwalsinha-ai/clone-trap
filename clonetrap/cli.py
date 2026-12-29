"""Command line interface. Every command prints JSON."""
import argparse
import json

from . import core
from .audit import audit
from .binary import inspect_file
from .formats import list_formats
from .manifest import verify
from .mcp import serve


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="clone-trap",
        description="Make AI cloning of your own app slower and more "
                    "expensive with reversible decoys.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ["audit", "protect", "harden", "verify", "remove",
                 "report", "doctor", "setup", "inspect"]:
        p = sub.add_parser(name)
        p.add_argument("path", nargs="?", default=".")
        p.add_argument("--seed", type=int, default=7)
        p.add_argument("--level", type=int, default=3,
                       help="decoy level 1 to 5, harden only")
        p.add_argument("--weave", action="store_true",
                       help="append marked unreachable decoy blocks to "
                            "JS, TS, Python, Go, Rust and PHP files")
    sub.add_parser("formats")
    sub.add_parser("mcp")
    args = parser.parse_args(argv)
    if args.cmd == "mcp":
        return serve()
    if args.cmd == "formats":
        out = list_formats()
    elif args.cmd == "inspect":
        out = inspect_file(args.path)
    elif args.cmd == "audit":
        out = audit(args.path)
    elif args.cmd in ("protect", "harden"):
        m = core.protect(args.path, args.seed, args.level, weave=args.weave)
        out = {"installed": True, "decoy_files": len(m["files"]),
               "woven_files": m["woven_files"], "level": m["level"]}
    elif args.cmd == "verify":
        out = verify(args.path)
    elif args.cmd == "remove":
        out = core.remove(args.path)
    elif args.cmd == "report":
        out = core.report(args.path)
    elif args.cmd == "doctor":
        out = core.doctor(args.path)
    else:
        out = core.setup(args.path)
    print(json.dumps(out, indent=2))
    return 0 if out.get("ok", True) else 1
