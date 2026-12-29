"""Minimal MCP stdio server. JSON-RPC 2.0, standard library only."""
import json
import sys

from . import core
from .audit import audit, scan_secrets
from .binary import inspect_file
from .constants import VERSION
from .formats import list_formats
from .manifest import verify


def _tool(name, description, props=None, required=None):
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": props or {},
                            "required": required or []}}


_PATH = {"path": {"type": "string"}}
TOOLS = [
    _tool("audit", "Scan an app folder. Reports formats by extension and "
                   "binary header, entry points, source maps, possible "
                   "secrets and an exposure score.", _PATH, ["path"]),
    _tool("harden", "Plant decoys in your own app before release. Optional "
                    "weave appends marked unreachable decoy blocks to "
                    "JS, TS, Python, Go, Rust and PHP files.",
          {"path": {"type": "string"}, "seed": {"type": "integer"},
           "level": {"type": "integer"}, "weave": {"type": "boolean"}},
          ["path"]),
    _tool("verify", "Prove real files are unchanged and decoys plus "
                    "manifest integrity are intact.", _PATH, ["path"]),
    _tool("report", "Decoy size by language and estimated extra tokens a "
                    "cloning agent wastes.", _PATH, ["path"]),
    _tool("remove", "Remove all decoys and restore woven files exactly.",
          _PATH, ["path"]),
    _tool("doctor", "Tool version, supported formats, decoy languages "
                    "and commands.", _PATH),
    _tool("list_formats", "Artifact formats audit recognises, by extension "
                          "and by binary magic."),
    _tool("inspect_binary", "Parse one binary header: WASM, ASAR, SQLite, "
                            "DEX, ELF, PE, Mach-O, GGUF or safetensors.",
          _PATH, ["path"]),
    _tool("scan_secrets", "Possible secret patterns in a folder. Pattern "
                          "names only, values are never returned.",
          _PATH, ["path"]),
    _tool("estimate_tokens", "Estimated extra tokens decoys cost a "
                             "cloning agent.", _PATH, ["path"]),
    _tool("weave_status", "Which real files carry woven decoy blocks and "
                          "how large they are.", _PATH, ["path"]),
    _tool("setup", "Write an MCP config snippet for this server into a "
                   "folder.", _PATH, ["path"]),
]


def call_tool(name, args):
    path = args.get("path", ".")
    if name == "audit":
        return audit(path)
    if name == "harden":
        m = core.protect(path, int(args.get("seed", 7)),
                         int(args.get("level", 3)),
                         weave=bool(args.get("weave", False)))
        return {"installed": True, "decoy_files": len(m["files"]),
                "woven_files": m["woven_files"], "level": m["level"]}
    if name == "verify":
        return verify(path)
    if name == "report":
        return core.report(path)
    if name == "remove":
        return core.remove(path)
    if name == "doctor":
        return core.doctor(path)
    if name == "list_formats":
        return list_formats()
    if name == "inspect_binary":
        return inspect_file(path)
    if name == "scan_secrets":
        return scan_secrets(path)
    if name == "estimate_tokens":
        return core.estimate(path)
    if name == "weave_status":
        return core.weave_status(path)
    if name == "setup":
        return core.setup(path)
    raise ValueError(f"unknown tool {name}")


def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "clone-trap", "version": VERSION}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = msg.get("params", {})
        try:
            out = call_tool(params.get("name"),
                            params.get("arguments", {}) or {})
            result = {"content": [{"type": "text",
                                   "text": json.dumps(out, indent=2)}],
                      "isError": False}
        except Exception as exc:  # report, never crash the server
            result = {"content": [{"type": "text", "text": str(exc)}],
                      "isError": True}
    elif method == "ping":
        result = {}
    elif method and method.startswith("notifications/"):
        return None
    else:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601,
                          "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
