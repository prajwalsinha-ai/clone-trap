# clone-trap

Make AI cloning of your own app slower and more expensive.

AI agents can read a shipped app and rebuild it in minutes. You cannot stop
someone reading code you ship. You can make the agent waste time and tokens
tracing dead paths first. clone-trap plants harmless decoys before release:
fake keys, decoy JS and Python modules, fake API routes, a fake database
schema, fake GraphQL types, old architecture and migration notes. Your real
code keeps working exactly the same, and `verify` proves it with hashes.

Python standard library only. No dependencies.

## Commands

```bash
python3 clone_trap.py audit   ./my-app    # how easy is this to clone?
python3 clone_trap.py harden  ./my-app    # plant the decoys (alias: protect)
python3 clone_trap.py verify  ./my-app    # real files unchanged? decoys intact?
python3 clone_trap.py report  ./my-app    # decoy size, estimated wasted tokens
python3 clone_trap.py remove  ./my-app    # clean everything, restore woven files
python3 clone_trap.py doctor  ./my-app    # version, formats, commands
python3 clone_trap.py setup   ./my-app    # write an MCP config snippet
python3 clone_trap.py mcp                 # run the MCP server on stdio
```

Options for harden: `--level 1..5` controls how many decoys, `--seed N` makes
them reproducible, `--weave` also appends marked unreachable decoy blocks to
your JS and Python files so the traps sit inside real files, not only in a
separate folder. Woven blocks sit between `clone-trap:weave:start` and
`clone-trap:weave:end` markers, never run, and `remove` strips them and
restores the file.

## Audit

`audit` scans the release folder and reports:

- formats found: Python, JavaScript, TypeScript, HTML, CSS, JSON, source maps,
  WASM, SQLite, Electron ASAR, model files, Android DEX, native binaries, PHP,
  Ruby, Go, Rust, Java, SQL, env and config files
- entry points an agent would start from
- shipped source maps and source map references
- possible secret patterns, named only, values are never printed
- an exposure score and a plain verdict

## Integrity

`harden` writes `.clone-trap.json` with a SHA-256 hash of every real file and
an integrity digest over the manifest itself. `verify` fails if a real file
changed, a decoy went missing, a woven block was edited, or the manifest was
tampered with. `report` estimates the extra tokens a cloning agent burns
reading decoys.

## MCP server

Works inside Claude Code, Codex, Cursor style agents:

```bash
python3 clone_trap.py setup ./my-app   # writes clone-trap-mcp.json
python3 clone_trap.py mcp              # stdio server
```

Tools: `audit`, `harden`, `verify`, `report`, `remove`, `doctor`,
`list_formats`. A skill file for agents is in `skills/clone-trap/SKILL.md`.

## Demo

```bash
cp -r examples/demo-app /tmp/demo-app
python3 clone_trap.py audit /tmp/demo-app
python3 clone_trap.py harden /tmp/demo-app --weave
python3 /tmp/demo-app/app.py        # still prints: real app
python3 clone_trap.py verify /tmp/demo-app
python3 clone_trap.py report /tmp/demo-app
python3 clone_trap.py remove /tmp/demo-app
```

## Honest limits

This cannot stop a determined human or agent reading your real code, and it
does not encrypt anything. It raises the cost: more files, more tokens, more
wrong turns. Audit recognises many artifact formats but only plants decoys
around source folders, it does not rewrite WASM, ASAR, DEX or native binaries
the way a full binary hardening tool would. Fake keys are random decoys,
never real secrets, but scanners may flag them, so remove decoys before open
sourcing. Only use it on software you own.

## Tests

```bash
pip install pytest
python -m pytest -q
```

24 tests: protect, weave and restore, audit formats and secrets, integrity
tamper detection, CLI end to end, MCP tools and stdio roundtrip.

MIT license.
