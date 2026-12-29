"""Shared constants for clone-trap."""

MANIFEST = ".clone-trap.json"
DECOY_DIR = ".clone-trap"
WEAVE_START = "clone-trap:weave:start"
WEAVE_END = "clone-trap:weave:end"
VERSION = "0.3.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             ".pytest_cache", DECOY_DIR}
ENTRY_NAMES = {"main.py", "app.py", "index.js", "main.js", "server.js",
               "index.html", "package.json", "pyproject.toml", "main.ts",
               "app.js", "main.go", "main.rs", "index.php", "Cargo.toml",
               "go.mod", "composer.json"}
COMMANDS = ["audit", "protect", "harden", "verify", "report", "remove",
            "doctor", "setup", "inspect", "formats", "mcp"]
