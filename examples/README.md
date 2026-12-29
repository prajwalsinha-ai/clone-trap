# Examples

demo-app is a tiny real app used in the README walkthrough:

```bash
cp -r examples/demo-app /tmp/demo-app
python3 clone_trap.py audit /tmp/demo-app
python3 clone_trap.py harden /tmp/demo-app --weave
python3 /tmp/demo-app/app.py        # still prints: real app
python3 clone_trap.py verify /tmp/demo-app
python3 clone_trap.py report /tmp/demo-app
python3 clone_trap.py remove /tmp/demo-app
```

binary-headers/make_samples.py writes small valid sample headers for
WASM, SQLite, DEX, ELF, PE, Mach-O, GGUF, safetensors and ASAR so you
can try the inspector without a real binary handy:

```bash
python3 examples/binary-headers/make_samples.py /tmp/samples
python3 clone_trap.py inspect /tmp/samples/model.gguf
python3 clone_trap.py audit /tmp/samples
```
