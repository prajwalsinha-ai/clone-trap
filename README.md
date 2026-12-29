# clone-trap

Make AI cloning of your own app slower and more expensive.

AI agents can read a shipped app and rebuild it in minutes. You cannot
stop someone reading code you ship. You can make the agent waste time
and tokens tracing dead paths first. clone-trap plants harmless decoys
before release: fake keys, decoy modules in JavaScript, TypeScript,
Python, Go, Rust and PHP, fake API routes, a fake database schema,
fake GraphQL types, old architecture and migration notes. Your real
code keeps working exactly the same, and verify proves it with hashes.

It also audits what you are about to ship. Audit detects formats by
extension and by binary magic, and parses the real headers of WASM,
Electron ASAR, SQLite, Android DEX, ELF, PE, Mach-O, GGUF and
safetensors files, so you know what a cloning agent can read before
you release. A renamed binary, a shipped source map or a WASM name
section shows up as a finding.

Python standard library only. No dependencies.

## Commands

```bash
python3 clone_trap.py audit   ./my-app    # how easy is this to clone?
python3 clone_trap.py harden  ./my-app    # plant the decoys (alias: protect)
python3 clone_trap.py verify  ./my-app    # real files unchanged? decoys intact?
python3 clone_trap.py report  ./my-app    # decoy size, estimated wasted tokens
python3 clone_trap.py remove  ./my-app    # clean everything, restore woven files
python3 clone_trap.py inspect ./app.asar  # parse one binary header
python3 clone_trap.py formats             # formats audit recognises
python3 clone_trap.py doctor  ./my-app    # version, formats, commands
python3 clone_trap.py setup   ./my-app    # write an MCP config snippet
python3 clone_trap.py mcp                 # run the MCP server on stdio
```

Options for harden: --level 1 to 5 controls how many decoys, --seed N
makes them reproducible, --weave also appends marked unreachable decoy
blocks to your JS, TS, Python, Go, Rust and PHP files so the traps sit
inside real files, not only in a separate folder. Woven blocks sit
between clone-trap:weave:start and clone-trap:weave:end markers, never
run, and remove strips them and restores the file. PHP files ending in
a closing tag are skipped when weaving.

## Audit and binary inspection

audit scans the release folder and reports:

- formats found, by extension and by magic bytes, so a renamed binary
  is flagged as an extension mismatch
- parsed binary headers: WASM sections and name section, ASAR file
  tree, SQLite page layout, DEX class counts, ELF and PE and Mach-O
  machine and sections, GGUF metadata, safetensors tensors and
  parameter count (detail in docs/FORMATS.md)
- entry points an agent would start from
- shipped source maps and source map references
- possible secret patterns, named only, values are never printed
- an exposure score and a plain verdict

inspect does the header parsing for a single file, which is handy for
checking one artifact before it ships.

## Integrity

harden writes .clone-trap.json with a SHA-256 hash of every real file,
every decoy, and an integrity digest over the manifest itself. verify
fails if a real file changed, a decoy was edited or went missing, a
woven block was touched, or the manifest was tampered with. report
breaks decoy bytes down by language and estimates the extra tokens a
cloning agent burns reading them. The token number is an estimate at
roughly four characters per token, not a real tokenizer count.

## MCP server

Works inside Claude Code, Codex, Cursor style agents:

```bash
python3 clone_trap.py setup ./my-app   # writes clone-trap-mcp.json
python3 clone_trap.py mcp              # stdio server
```

12 tools: audit, harden, verify, report, remove, doctor, list_formats,
inspect_binary, scan_secrets, estimate_tokens, weave_status, setup.
Detail in docs/MCP.md. A skill file for agents is in
skills/clone-trap/SKILL.md.

## Layout

The implementation is a package, one module per concern, with thin
entry point shims so old commands keep working:

- clonetrap/formats.py: extension and magic detection
- clonetrap/binary.py: WASM, ASAR, SQLite, DEX, ELF, PE, Mach-O, GGUF
  and safetensors header parsers
- clonetrap/audit.py: folder scan, findings, exposure score
- clonetrap/decoys.py: decoy generators for six languages
- clonetrap/weave.py: woven blocks and exact restore
- clonetrap/manifest.py: hashes, integrity, verify
- clonetrap/core.py: harden, remove, report, doctor, setup
- clonetrap/mcp.py and clonetrap/cli.py: the two front ends
- clone_trap.py and mcp_server.py: entry point shims

## Demo

```bash
cp -r examples/demo-app /tmp/demo-app
python3 clone_trap.py audit /tmp/demo-app
python3 clone_trap.py harden /tmp/demo-app --weave
python3 /tmp/demo-app/app.py        # still prints: real app
python3 clone_trap.py verify /tmp/demo-app
python3 clone_trap.py report /tmp/demo-app
python3 clone_trap.py remove /tmp/demo-app

python3 examples/binary-headers/make_samples.py /tmp/samples
python3 clone_trap.py inspect /tmp/samples/model.gguf
python3 clone_trap.py audit /tmp/samples
```

## Honest limits

This cannot stop a determined human or agent reading your real code,
and it does not encrypt anything. It raises the cost: more files, more
tokens, more wrong turns. Audit parses binary headers but harden does
not rewrite WASM, ASAR, DEX or native binaries the way a full binary
hardening tool would. It plants decoys around source folders.
safetensors and ASAR have no fixed magic, so those two are detected by
extension and then confirmed by parsing. Fake keys are random decoys,
never real secrets, but scanners may flag them, so remove decoys
before open sourcing. Only use it on software you own.

## Tests

```bash
pip install pytest
python -m pytest -q
```

58 tests: protect, weave and restore in six languages, audit formats
and secrets, binary header parsers with hand built fixtures, integrity
tamper detection, CLI end to end, MCP tools and stdio roundtrip.

MIT license.
