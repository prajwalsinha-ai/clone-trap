#!/usr/bin/env python3
"""Minimal MCP stdio server for clone-trap. JSON-RPC 2.0, stdlib only.

Tools: audit, harden, verify, report, remove, doctor, list_formats.
Run: python3 clone_trap.py mcp   (or python3 mcp_server.py)
"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import clone_trap as ct

TOOLS = [
    {"name": "audit", "description": "Scan an app folder, report formats, entry points, source maps, possible secrets and exposure score.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "harden", "description": "Plant decoys in your own app before release. Optional weave appends marked unreachable decoy blocks to JS/Python files.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string"}, "seed": {"type": "integer"},
         "level": {"type": "integer"}, "weave": {"type": "boolean"}}, "required": ["path"]}},
    {"name": "verify", "description": "Prove real files are unchanged and decoys plus manifest integrity are intact.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "report", "description": "Decoy size and estimated extra tokens a cloning agent wastes.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "remove", "description": "Remove all decoys and restore woven files exactly.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "doctor", "description": "Tool version, supported formats and commands.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "list_formats", "description": "Artifact formats audit recognises.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def call_tool(name, args):
    path = args.get("path", ".")
    if name == "audit":
        return ct.audit(path)
    if name == "harden":
        m = ct.protect(path, int(args.get("seed", 7)), int(args.get("level", 3)),
                       weave=bool(args.get("weave", False)))
        return {"installed": True, "decoy_files": len(m["files"]),
                "woven_files": m["woven_files"]}
    if name == "verify":
        return ct.verify(path)
    if name == "report":
        return ct.report(path)
    if name == "remove":
        return ct.remove(path)
    if name == "doctor":
        return ct.doctor(path)
    if name == "list_formats":
        return {"formats": sorted(set(ct.FORMATS.values())),
                "extensions": ct.FORMATS}
    raise ValueError(f"unknown tool {name}")


def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "clone-trap", "version": ct.VERSION}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = msg.get("params", {})
        try:
            out = call_tool(params.get("name"), params.get("arguments", {}) or {})
            result = {"content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                      "isError": False}
        except Exception as e:  # report, never crash the server
            result = {"content": [{"type": "text", "text": str(e)}], "isError": True}
    elif method == "ping":
        result = {}
    elif method and method.startswith("notifications/"):
        return None
    else:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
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


if __name__ == "__main__":
    raise SystemExit(serve())
