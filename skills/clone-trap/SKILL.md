# Clone Trap

Use when the owner wants to harden their own app before release so AI cloning
agents waste time and tokens on decoys.

1. Audit first: `python3 clone_trap.py audit <app>`
2. Inspect shipped binaries if audit finds any:
   `python3 clone_trap.py inspect <file>` parses WASM, ASAR, SQLite, DEX,
   ELF, PE, Mach-O, GGUF and safetensors headers.
3. Harden: `python3 clone_trap.py harden <app> --weave`
4. Verify real files unchanged: `python3 clone_trap.py verify <app>`
5. Report wasted-token estimate: `python3 clone_trap.py report <app>`
6. Remove before open sourcing: `python3 clone_trap.py remove <app>`

Or use the MCP tools: audit, harden, verify, report, remove, doctor,
list_formats, inspect_binary, scan_secrets, estimate_tokens, weave_status,
setup. Only ever run this on software the user owns.
