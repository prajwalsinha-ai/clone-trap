#!/usr/bin/env python3
"""Write small valid sample binary headers to try the inspector.

Usage: python3 make_samples.py /tmp/samples
Then:  python3 clone_trap.py inspect /tmp/samples/model.gguf
"""
import json
import struct
import sys
from pathlib import Path


def wasm():
    def section(sid, payload):
        return bytes([sid, len(payload)]) + payload
    return (b"\x00asm\x01\x00\x00\x00"
            + section(1, b"\x01\x60\x00\x00")
            + section(3, b"\x01\x00")
            + section(7, b"\x01\x04main\x00\x00")
            + section(10, b"\x01\x02\x00\x0b"))


def sqlite():
    data = bytearray(4096)
    data[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", data, 16, 4096)
    data[18] = data[19] = 1
    struct.pack_into(">I", data, 28, 1)
    struct.pack_into(">I", data, 56, 1)
    return bytes(data)


def gguf():
    def s(text):
        return struct.pack("<Q", len(text)) + text.encode()
    meta = (s("general.architecture") + struct.pack("<I", 8) + s("llama")
            + s("general.name") + struct.pack("<I", 8) + s("sample"))
    return b"GGUF" + struct.pack("<IQQ", 3, 2, 2) + meta


def safetensors():
    header = json.dumps({
        "__metadata__": {"format": "pt"},
        "weight": {"dtype": "F32", "shape": [2, 2],
                   "data_offsets": [0, 16]},
    }).encode()
    return struct.pack("<Q", len(header)) + header + b"\x00" * 16


def asar():
    tree = {"files": {"package.json": {"size": 42, "offset": "0"},
                      "index.js": {"size": 128, "offset": "42"}}}
    payload = json.dumps(tree).encode()
    return (struct.pack("<IIII", 4, len(payload) + 8, len(payload) + 4,
                        len(payload)) + payload + b"x" * 170)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "samples")
    out.mkdir(parents=True, exist_ok=True)
    samples = {"core.wasm": wasm(), "data.sqlite": sqlite(),
               "model.gguf": gguf(), "model.safetensors": safetensors(),
               "app.asar": asar()}
    for name, data in samples.items():
        (out / name).write_bytes(data)
        print(out / name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
