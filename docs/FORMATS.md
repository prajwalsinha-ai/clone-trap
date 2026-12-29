# Formats audit understands

Audit decides a file format two ways: by extension, and by the magic
bytes at the start of the file. When they disagree, audit reports an
extension mismatch, because a renamed binary is exactly the kind of
thing a cloning agent finds first.

## Binary headers that get parsed

Run `python3 clone_trap.py inspect <file>` on any of these.

- WASM: version, section list with sizes, type, import, function and
  export counts, and whether a name section is present. A name section
  hands a cloner your original function names.
- Electron ASAR: the JSON file tree inside the archive, file count,
  total bytes, unpacked files, and whether package.json is inside.
- SQLite: page size, page count, text encoding, schema cookie and
  format, user version, application id, WAL mode.
- Android DEX: version, checksum, SHA-1 signature, string, type, proto,
  field, method and class counts.
- ELF: 32 or 64 bit, endianness, type, machine, entry point, program
  and section header counts.
- PE: machine, PE32 or PE32+, DLL or executable, entry RVA, section
  table with names and sizes.
- Mach-O: thin or fat, CPU, file type, load command count. Fat binaries
  list every architecture slice.
- GGUF: version, tensor count, and the metadata key values, including
  architecture and model name. Arrays and all scalar types are decoded.
- safetensors: tensor count, dtypes, total parameter count, metadata,
  and a sample of tensor names. Tensor names alone reveal the model
  architecture.

Parsers only read headers. Nothing is executed, loaded or rewritten.
Truncated or malformed files come back with valid set to false and a
reason, instead of crashing the audit.

## Source and config formats

Python, JavaScript, TypeScript, PHP, Ruby, Go, Rust, Java, Kotlin,
Swift, C, C++, HTML, CSS, JSON, SQL, GraphQL, source maps, env files,
Markdown, YAML, TOML and INI config, plus zip, gzip, PNG and JPEG by
magic. Text formats are also scanned for possible secret patterns.
Only pattern names are reported, never values.
