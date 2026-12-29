import json, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from clone_trap import protect, verify, remove, report, audit, doctor, setup, harden
import mcp_server

ROOT = Path(__file__).parent


def app(tmp_path):
    (tmp_path / 'app.py').write_text("print('real')\n")
    (tmp_path / 'index.js').write_text("console.log('real');\n")
    (tmp_path / 'index.html').write_text("<html>real</html>\n")
    return tmp_path


def test_protect_keeps_real(tmp_path):
    a = app(tmp_path); m = protect(a)
    assert verify(a)['ok']
    assert (a / 'app.py').read_text() == "print('real')\n"
    assert len(m['files']) > 20


def test_fake_keys(tmp_path):
    a = app(tmp_path); protect(a)
    assert 'decoy-' in (a / '.clone-trap/.env.example.decoy').read_text()


def test_js_and_py_decoys(tmp_path):
    a = app(tmp_path); protect(a)
    assert list((a / '.clone-trap').glob('decoy_*.js'))
    assert list((a / '.clone-trap').glob('decoy_*.py'))


def test_fake_routes_schema_graphql(tmp_path):
    a = app(tmp_path); protect(a)
    routes = json.loads((a / '.clone-trap/fake_routes.json').read_text())
    assert len(routes) >= 30
    assert 'CREATE TABLE' in (a / '.clone-trap/fake_schema.sql').read_text()
    assert 'type Legacy' in (a / '.clone-trap/fake_graphql.graphql').read_text()


def test_report_tokens(tmp_path):
    a = app(tmp_path); protect(a)
    r = report(a)
    assert r['estimated_extra_tokens'] > 1000 and r['ok']


def test_remove(tmp_path):
    a = app(tmp_path); protect(a); remove(a)
    assert not (a / '.clone-trap').exists() and (a / 'app.py').exists()
    assert not (a / '.clone-trap.json').exists()


def test_deterministic(tmp_path):
    a = app(tmp_path); protect(a, seed=1)
    first = (a / '.clone-trap/decoy_0.py').read_text(); remove(a); protect(a, seed=1)
    assert first == (a / '.clone-trap/decoy_0.py').read_text()


def test_level_scales(tmp_path):
    a = app(tmp_path); m1 = protect(a, level=1); remove(a); m5 = protect(a, level=5)
    assert len(m5['files']) > len(m1['files'])


def test_double_protect_refused(tmp_path):
    a = app(tmp_path); protect(a)
    try:
        protect(a); assert False
    except SystemExit:
        pass


def test_verify_detects_real_change(tmp_path):
    a = app(tmp_path); protect(a)
    (a / 'app.py').write_text("print('tampered')\n")
    v = verify(a)
    assert not v['ok'] and 'app.py' in v['real_files_changed']


def test_verify_detects_missing_decoy(tmp_path):
    a = app(tmp_path); m = protect(a)
    (a / m['files'][0]).unlink()
    assert not verify(a)['ok']


def test_manifest_integrity_tamper(tmp_path):
    a = app(tmp_path); protect(a)
    p = a / '.clone-trap.json'; m = json.loads(p.read_text()); m['level'] = 99
    p.write_text(json.dumps(m))
    v = verify(a)
    assert not v['manifest_integrity_ok'] and not v['ok']


def test_weave_py_js_and_restore(tmp_path):
    a = app(tmp_path)
    orig_py = (a / 'app.py').read_text(); orig_js = (a / 'index.js').read_text()
    m = protect(a, weave=True)
    assert set(m['woven_files']) == {'app.py', 'index.js'}
    assert 'clone-trap:weave:start' in (a / 'app.py').read_text()
    assert verify(a)['ok']
    remove(a)
    assert (a / 'app.py').read_text() == orig_py
    assert (a / 'index.js').read_text() == orig_js


def test_weave_still_runs(tmp_path):
    a = app(tmp_path); protect(a, weave=True)
    r = subprocess.run([sys.executable, str(a / 'app.py')], capture_output=True, text=True)
    assert r.returncode == 0 and 'real' in r.stdout


def test_audit_formats_and_entries(tmp_path):
    a = app(tmp_path)
    (a / 'bundle.js.map').write_text('{}')
    (a / 'data.sqlite').write_bytes(b'SQLite format 3\x00')
    out = audit(a)
    assert out['formats']['python'] == 1 and out['formats']['source-map'] == 1
    assert 'app.py' in out['entry_points']
    kinds = {f['kind'] for f in out['findings']}
    assert 'source-map' in kinds and 'sqlite' in kinds


def test_audit_secret_pattern_no_value_leaked(tmp_path):
    a = app(tmp_path)
    (a / 'config.py').write_text("KEY = 'sk-" + "A" * 30 + "'\n")
    out = audit(a)
    assert any(f['kind'] == 'possible-secret' for f in out['findings'])
    assert 'A' * 30 not in json.dumps(out)


def test_audit_after_protect(tmp_path):
    a = app(tmp_path); protect(a)
    assert audit(a)['clone_trap_installed'] is True


def test_harden_alias(tmp_path):
    a = app(tmp_path); harden(a); assert verify(a)['ok']


def test_doctor_and_setup(tmp_path):
    a = app(tmp_path)
    d = doctor(a)
    assert d['format_count'] >= 15 and 'audit' in d['commands']
    out = setup(a)
    cfg = json.loads(Path(out['written']).read_text())
    assert 'clone-trap' in cfg['mcpServers']


def test_cli_audit_harden_verify_report_remove(tmp_path):
    a = app(tmp_path)
    for cmd in ['audit', 'harden', 'verify', 'report', 'remove']:
        r = subprocess.run([sys.executable, 'clone_trap.py', cmd, str(a)],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0, (cmd, r.stdout, r.stderr)
        json.loads(r.stdout)


def test_cli_weave_flag(tmp_path):
    a = app(tmp_path)
    r = subprocess.run([sys.executable, 'clone_trap.py', 'protect', str(a), '--weave'],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and json.loads(r.stdout)['woven_files']


def test_mcp_tools_list_and_call(tmp_path):
    a = app(tmp_path)
    listed = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = {t['name'] for t in listed['result']['tools']}
    assert {'audit', 'harden', 'verify', 'report', 'remove', 'doctor',
            'list_formats'} <= names
    init = mcp_server.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize"})
    assert init['result']['serverInfo']['name'] == 'clone-trap'
    call = mcp_server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                              "params": {"name": "harden",
                                         "arguments": {"path": str(a), "weave": True}}})
    assert not call['result']['isError']
    assert verify(a)['ok']


def test_mcp_unknown_tool_is_error_not_crash():
    call = mcp_server.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                              "params": {"name": "nope", "arguments": {}}})
    assert call['result']['isError']


def test_mcp_stdio_roundtrip(tmp_path):
    a = app(tmp_path)
    msgs = "\n".join(json.dumps(m) for m in [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "audit", "arguments": {"path": str(a)}}},
    ]) + "\n"
    r = subprocess.run([sys.executable, 'clone_trap.py', 'mcp'], cwd=ROOT,
                       input=msgs, capture_output=True, text=True)
    assert r.returncode == 0
    lines = [json.loads(x) for x in r.stdout.strip().splitlines()]
    assert len(lines) == 2 and lines[1]['id'] == 2
