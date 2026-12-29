#!/usr/bin/env python3
"""clone-trap entry point. The implementation lives in the clonetrap
package, split by concern: formats, binary, audit, decoys, weave,
manifest, core, mcp and cli. This file keeps the old import path and
command working: python3 clone_trap.py audit ./my-app
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from clonetrap import *  # noqa: F401,F403
from clonetrap import (FORMATS, VERSION, audit, doctor, harden, protect,
                       remove, report, setup, verify)
from clonetrap.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
