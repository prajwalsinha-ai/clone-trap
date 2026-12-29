# clone-trap

Protect your app from AI cloning by planting harmless decoys before release.

It adds fake keys, decoy modules, old architecture notes and fake routes in `.clone-trap/`. A cloning agent wastes time and tokens tracing dead paths. Your real code is not changed, and `verify` proves it with hashes.

## Use

```bash
python3 clone_trap.py protect ./my-app
python3 clone_trap.py verify ./my-app
python3 clone_trap.py report ./my-app
python3 clone_trap.py remove ./my-app
```

Works for apps, websites and games. Includes a skill file for Claude Code and Codex style agents in `skills/clone-trap/SKILL.md`.

## Honest limits

This cannot stop someone reading real code. It makes cloning slower and more expensive. Decoys are clearly in a separate folder for the owner, so remove them before open sourcing. Fake keys are random decoys, never real secrets.

MIT license.
