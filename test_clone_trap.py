import json,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from clone_trap import protect,verify,remove,report
def app(tmp_path):
 (tmp_path/'app.py').write_text("print('real')\n"); return tmp_path
def test_protect_keeps_real(tmp_path):
 a=app(tmp_path); m=protect(a); assert verify(a)['ok']; assert (a/'app.py').read_text()=="print('real')\n"; assert len(m['files'])>10
def test_fake_keys(tmp_path):
 a=app(tmp_path); protect(a); t=(a/'.clone-trap/.env.example.decoy').read_text(); assert 'decoy-' in t
def test_report_tokens(tmp_path):
 a=app(tmp_path); protect(a); assert report(a)['estimated_extra_tokens']>100
def test_remove(tmp_path):
 a=app(tmp_path); protect(a); remove(a); assert not (a/'.clone-trap').exists(); assert (a/'app.py').exists()
def test_deterministic(tmp_path):
 a=app(tmp_path); protect(a,seed=1); first=(a/'.clone-trap/decoy_0.py').read_text(); remove(a); protect(a,seed=1); assert first==(a/'.clone-trap/decoy_0.py').read_text()
def test_cli(tmp_path):
 a=app(tmp_path); r=subprocess.run([sys.executable,'clone_trap.py','protect',str(a)],cwd=Path(__file__).parent,capture_output=True,text=True); assert r.returncode==0
