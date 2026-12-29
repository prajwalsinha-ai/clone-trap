# MCP server

clone-trap ships a small MCP server on stdio, standard library only,
so coding agents can audit and harden your own app without shelling
out to the CLI.

## Setup

```bash
python3 clone_trap.py setup ./my-app   # writes clone-trap-mcp.json
python3 clone_trap.py mcp              # run the server on stdio
```

Paste the generated snippet into your agent config. It looks like:

```json
{
  "mcpServers": {
    "clone-trap": {
      "command": "python3",
      "args": ["/path/to/clone-trap/clone_trap.py", "mcp"]
    }
  }
}
```

## Tools

- audit: formats, entry points, source maps, possible secrets, binary
  header summaries and an exposure score for a folder.
- harden: plant decoys. Takes path, seed, level and weave.
- verify: real files unchanged, decoys and manifest integrity intact.
- report: decoy bytes by language, woven bytes, token estimate.
- remove: delete decoys and restore woven files exactly.
- doctor: version, supported formats, decoy languages, commands.
- list_formats: every format audit recognises.
- inspect_binary: parse one WASM, ASAR, SQLite, DEX, ELF, PE, Mach-O,
  GGUF or safetensors header.
- scan_secrets: possible secret pattern names in a folder. Values are
  never returned.
- estimate_tokens: estimated extra tokens the decoys cost.
- weave_status: woven files, marker presence and woven byte counts.
- setup: write the MCP config snippet into a folder.

Errors come back as tool errors with isError set. The server does not
crash on a bad path or an unknown tool.
