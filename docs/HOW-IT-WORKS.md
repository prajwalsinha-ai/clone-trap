# How it works

Three layers, all reversible:

1. Decoy folder. Fake keys, decoy modules in JavaScript, TypeScript,
   Python, Go, Rust and PHP, fake API routes, a fake SQL schema, fake
   GraphQL types, old architecture and migration notes. An agent that
   reads everything pays tokens for all of it. The seed makes the
   decoys reproducible, the level from 1 to 5 controls how many.
2. Weaving. With --weave, marked unreachable decoy blocks are appended
   inside real JS, TS, Python, Go, Rust and PHP files, so skimming
   only real files still hits traps. Blocks sit between
   clone-trap:weave:start and clone-trap:weave:end markers and define
   names nothing calls. Remove strips the blocks and restores the
   files. PHP files ending in a closing tag are skipped, because
   appending there would print as HTML.
3. Integrity. The manifest hashes every real file, every decoy and
   itself. Verify fails if a real file changed, a decoy was edited or
   deleted, a woven block was touched, or the manifest was tampered
   with.

Before any of that, audit tells you what you are shipping. It detects
formats by extension and by binary magic, parses the headers of WASM,
ASAR, SQLite, DEX, ELF, PE, Mach-O, GGUF and safetensors files, flags
source maps, env files, possible secret patterns and renamed binaries,
and gives an exposure score. See FORMATS.md for the detail and MCP.md
for the agent tools.

What it does not do: encrypt code, rewrite binaries, or stop a patient
human. It makes cloning expensive, not impossible.
