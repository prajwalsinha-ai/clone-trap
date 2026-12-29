import json
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import clone_trap
from clonetrap import audit, doctor, harden, protect, remove, report, verify
from clonetrap.decoys import LANGUAGE_DECOYS, build_decoys
from clonetrap.mcp import TOOLS, call_tool, handle
from clonetrap.secrets import scan_text
from clonetrap.weave import strip_weave
from test_binary import asar_bytes, elf_bytes, gguf_bytes, wasm_bytes

ROOT = Path(__file__).parent.parent


def polyglot_app(tmp_path):
    (tmp_path / "app.py").write_text("print('real')\n")
    (tmp_path / "index.js").write_text("console.log('real');\n")
    (tmp_path / "main.ts").write_text("export const x: number = 1;\n")
    (tmp_path / "main.go").write_text("package main\nfunc main() {}\n")
    (tmp_path / "lib.rs").write_text("pub fn real() -> i64 { 1 }\n")
    (tmp_path / "index.php").write_text("<?php echo 'real';\n")
    return tmp_path


def test_decoys_cover_six_languages(tmp_path):
    a = polyglot_app(tmp_path)
    protect(a)
    for lang, (template, _gen) in LANGUAGE_DECOYS.items():
        assert list((a / ".clone-trap").glob(template.format(i="*"))), lang
    assert set(LANGUAGE_DECOYS) == {"python", "javascript", "typescript",
                                    "go", "rust", "php"}


def test_decoy_build_is_deterministic():
    assert build_decoys(3, 2) == build_decoys(3, 2)
    assert build_decoys(3, 2) != build_decoys(4, 2)


def test_weave_all_languages_and_restore(tmp_path):
    a = polyglot_app(tmp_path)
    originals = {p.name: p.read_text() for p in a.iterdir()}
    m = protect(a, weave=True)
    assert set(m["woven_files"]) == set(originals)
    for name in originals:
        assert "clone-trap:weave:start" in (a / name).read_text()
    assert verify(a)["ok"]
    remove(a)
    for name, text in originals.items():
        assert (a / name).read_text() == text


def test_weave_skips_closed_php_tag(tmp_path):
    a = polyglot_app(tmp_path)
    (a / "index.php").write_text("<?php echo 'real'; ?>\n")
    m = protect(a, weave=True)
    assert "index.php" not in m["woven_files"]
    assert verify(a)["ok"]


def test_strip_weave_roundtrip():
    text = "real\n# clone-trap:weave:start\njunk\n# clone-trap:weave:end\n"
    assert strip_weave(text) == "real\n"


def test_verify_detects_edited_decoy(tmp_path):
    a = polyglot_app(tmp_path)
    m = protect(a)
    target = a / m["files"][0]
    target.write_text(target.read_text() + "edited\n")
    v = verify(a)
    assert not v["ok"]
    assert m["files"][0] in v["decoys_changed_or_missing"]


def test_level_bounds(tmp_path):
    a = polyglot_app(tmp_path)
    for bad in (0, 6):
        try:
            protect(a, level=bad)
            assert False
        except SystemExit:
            pass


def test_audit_parses_binaries_and_mismatch(tmp_path):
    a = polyglot_app(tmp_path)
    (a / "core.wasm").write_bytes(wasm_bytes())
    (a / "app.asar").write_bytes(asar_bytes())
    (a / "model.gguf").write_bytes(gguf_bytes())
    (a / "photo.png").write_bytes(elf_bytes())
    out = audit(a)
    by_file = {b["file"]: b for b in out["binaries"]}
    assert by_file["core.wasm"]["has_name_section"]
    assert by_file["app.asar"]["file_count"] == 3
    assert by_file["model.gguf"]["architecture"] == "llama"
    assert by_file["photo.png"]["format"] == "elf"
    kinds = {(f["file"], f["kind"]) for f in out["findings"]}
    assert ("photo.png", "extension-mismatch") in kinds
    assert out["formats"]["wasm"] == 1 and out["formats"]["elf"] == 1


def test_report_breaks_down_by_language(tmp_path):
    a = polyglot_app(tmp_path)
    protect(a, weave=True)
    r = report(a)
    for lang in ("python", "javascript", "typescript", "go", "rust", "php"):
        assert r["decoy_bytes_by_language"][lang] > 0
    assert r["woven_bytes"] > 0 and r["estimated_extra_tokens"] > 1000


def test_secret_patterns_broad():
    text = ("a='sk-ant-" + "A" * 30 + "' b='xoxb-1234567890-abcdef' "
            "c='postgres://u:p@host/db'")
    found = scan_text(text)
    assert "anthropic-style key" in found
    assert "slack token" in found
    assert "database url with password" in found


def test_mcp_has_at_least_ten_tools():
    names = {t["name"] for t in TOOLS}
    assert len(names) >= 10
    assert {"inspect_binary", "scan_secrets", "estimate_tokens",
            "weave_status", "setup"} <= names


def test_mcp_inspect_and_estimate(tmp_path):
    a = polyglot_app(tmp_path)
    (a / "core.wasm").write_bytes(wasm_bytes())
    info = call_tool("inspect_binary", {"path": str(a / "core.wasm")})
    assert info["format"] == "wasm" and info["valid"]
    assert call_tool("estimate_tokens", {"path": str(a)})["installed"] is False
    harden(a, weave=True)
    est = call_tool("estimate_tokens", {"path": str(a)})
    assert est["installed"] and est["estimated_extra_tokens"] > 0
    status = call_tool("weave_status", {"path": str(a)})
    assert status["woven_files"] and all(
        w["marker_present"] for w in status["woven_files"])
    secrets = call_tool("scan_secrets", {"path": str(a)})
    assert "findings" in secrets


def test_mcp_unknown_method():
    resp = handle({"jsonrpc": "2.0", "id": 9, "method": "nope/nope"})
    assert resp["error"]["code"] == -32601


def test_cli_inspect_and_formats(tmp_path):
    a = polyglot_app(tmp_path)
    (a / "core.wasm").write_bytes(wasm_bytes())
    r = subprocess.run([sys.executable, "clone_trap.py", "inspect",
                        str(a / "core.wasm")], cwd=ROOT,
                       capture_output=True, text=True)
    assert r.returncode == 0 and json.loads(r.stdout)["format"] == "wasm"
    r = subprocess.run([sys.executable, "clone_trap.py", "formats"],
                       cwd=ROOT, capture_output=True, text=True)
    out = json.loads(r.stdout)
    assert "gguf" in out["formats"] and "wasm" in out["binary_formats"]


def test_doctor_lists_languages_and_binaries(tmp_path):
    d = doctor(tmp_path)
    assert set(d["decoy_languages"]) == set(LANGUAGE_DECOYS)
    assert {"wasm", "gguf", "safetensors", "electron-asar"} <= set(
        d["binary_formats"])
    assert "inspect" in d["commands"] and "formats" in d["commands"]


def test_shim_reexports_package_api():
    assert clone_trap.VERSION == "0.3.0"
    assert clone_trap.protect is protect
    assert clone_trap.FORMATS[".gguf"] == "gguf"


def test_manifest_records_decoy_hashes(tmp_path):
    a = polyglot_app(tmp_path)
    m = protect(a)
    assert m["version"] == 3
    assert set(m["decoy_hashes"]) == set(m["files"])
    assert m["audit_before"]["formats"]["go"] == 1
