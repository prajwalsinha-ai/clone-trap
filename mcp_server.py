#!/usr/bin/env python3
"""MCP stdio server entry point. Implementation: clonetrap/mcp.py.
Run: python3 clone_trap.py mcp   (or python3 mcp_server.py)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from clonetrap.mcp import TOOLS, call_tool, handle, serve

if __name__ == "__main__":
    raise SystemExit(serve())
