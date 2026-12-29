# Clone Trap

Use when the owner wants to harden their own app before release so AI cloning
agents waste time and tokens on decoys.

1. Audit first: `python3 clone_trap.py audit <app>`
2. Harden: `python3 clone_trap.py harden <app> --weave`
3. Verify real files unchanged: `python3 clone_trap.py verify <app>`
4. Report wasted-token estimate: `python3 clone_trap.py report <app>`
5. Remove before open sourcing: `python3 clone_trap.py remove <app>`

Or use the MCP tools: audit, harden, verify, report, remove, doctor,
list_formats. Only ever run this on software the user owns.
