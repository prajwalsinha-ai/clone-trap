"""Weaving marked unreachable decoy blocks into real source files.

Blocks sit between clone-trap:weave:start and clone-trap:weave:end
comment markers. They define names nothing calls, so behaviour does not
change. remove strips exactly those lines and restores the file.
"""
from .constants import WEAVE_END, WEAVE_START
from .decoys import rnd

WEAVABLE = {".py": "python", ".js": "javascript", ".mjs": "javascript",
            ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript",
            ".go": "go", ".rs": "rust", ".php": "php"}


def _block_py(r, i):
    body = "\n".join(
        f"    def _legacy_path_{i}_{j}(self, x):\n"
        f"        # retired branch, kept for audit history {j}\n"
        f"        return x + {j}" for j in range(6))
    return (f"\n# {WEAVE_START}\n"
            f"class _LegacyShim{i}:\n"
            f"    # old implementation, no longer wired up\n{body}\n"
            f"_LEGACY_TOKEN_{i} = 'decoy-{rnd(r, 20)}'\n"
            f"# {WEAVE_END}\n")


def _block_js(r, i, typed=False):
    sig = "(x: number): number" if typed else "(x)"
    body = "\n".join(
        f"function _legacyPath{i}_{j}{sig} {{ return x + {j}; }} // retired branch {j}"
        for j in range(6))
    return (f"\n// {WEAVE_START}\n{body}\n"
            f"const _LEGACY_TOKEN_{i} = 'decoy-{rnd(r, 20)}';\n"
            f"// {WEAVE_END}\n")


def _block_go(r, i):
    body = "\n".join(
        f"func legacyShim{i}_{j}(x int) int {{ return x + {j} }} // retired branch {j}"
        for j in range(6))
    return (f"\n// {WEAVE_START}\n{body}\n"
            f"const legacyToken{i} = \"decoy-{rnd(r, 20)}\"\n"
            f"// {WEAVE_END}\n")


def _block_rust(r, i):
    body = "\n".join(
        f"fn legacy_shim_{i}_{j}(x: i64) -> i64 {{ x + {j} }} // retired branch {j}"
        for j in range(6))
    return (f"\n// {WEAVE_START}\n{body}\n"
            f"const LEGACY_TOKEN_{i}: &str = \"decoy-{rnd(r, 20)}\";\n"
            f"// {WEAVE_END}\n")


def _block_php(r, i):
    body = "\n".join(
        f"function legacy_shim_{i}_{j}($x) {{ return $x + {j}; }} // retired branch {j}"
        for j in range(6))
    return (f"\n// {WEAVE_START}\n{body}\n"
            f"$LEGACY_TOKEN_{i} = 'decoy-{rnd(r, 20)}';\n"
            f"// {WEAVE_END}\n")


_BUILDERS = {"python": _block_py,
             "javascript": lambda r, i: _block_js(r, i),
             "typescript": lambda r, i: _block_js(r, i, typed=True),
             "go": _block_go, "rust": _block_rust, "php": _block_php}


def weave_block(language, r, i):
    return _BUILDERS[language](r, i)


def strip_weave(text):
    out, skipping = [], False
    for line in text.splitlines(keepends=True):
        if WEAVE_START in line:
            skipping = True
            continue
        if WEAVE_END in line:
            skipping = False
            continue
        if not skipping:
            out.append(line)
    return "".join(out).rstrip("\n") + "\n"


def woven_bytes(text):
    if WEAVE_START not in text:
        return 0
    return max(0, len(text.encode()) - len(strip_weave(text).encode()))
