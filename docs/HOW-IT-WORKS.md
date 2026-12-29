# How it works

Three layers, all reversible:

1. Decoy folder. Fake keys, decoy JS and Python modules, fake routes, fake
   SQL schema, fake GraphQL types, old architecture notes. An agent that
   reads everything pays tokens for all of it.
2. Weaving. With --weave, marked unreachable decoy blocks are appended inside
   real JS and Python files, so skimming only real files still hits traps.
   Remove strips the blocks and restores the files.
3. Integrity. The manifest hashes every real file and itself. Verify proves
   nothing real changed and no decoy was quietly deleted.

What it does not do: encrypt code, rewrite binaries, or stop a patient
human. It makes cloning expensive, not impossible.
