import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from clonetrap.binary import (inspect_bytes, parse_asar, parse_dex,
                              parse_elf, parse_gguf, parse_macho, parse_pe,
                              parse_safetensors, parse_sqlite, parse_wasm)
from clonetrap.formats import detect, format_for_magic


def wasm_bytes():
    # type section (1 func type), function, export, code, custom name
    def section(sid, payload):
        return bytes([sid, len(payload)]) + payload
    return (b"\x00asm\x01\x00\x00\x00"
            + section(1, b"\x01\x60\x00\x00")
            + section(3, b"\x01\x00")
            + section(7, b"\x01\x04main\x00\x00")
            + section(10, b"\x01\x02\x00\x0b")
            + section(0, b"\x04name\x00"))


def sqlite_bytes():
    data = bytearray(100)
    data[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", data, 16, 4096)
    data[18] = data[19] = 2
    struct.pack_into(">I", data, 28, 10)   # pages
    struct.pack_into(">I", data, 56, 1)    # utf-8
    struct.pack_into(">I", data, 60, 7)    # user version
    return bytes(data)


def dex_bytes():
    data = bytearray(112)
    data[:8] = b"dex\n035\x00"
    struct.pack_into("<I", data, 32, 4096)
    struct.pack_into("<I", data, 36, 112)
    struct.pack_into("<I", data, 40, 0x12345678)
    struct.pack_into("<I", data, 56, 100)  # strings
    struct.pack_into("<I", data, 96, 12)   # classes
    return bytes(data)


def elf_bytes(bits=64):
    data = bytearray(64)
    data[:4] = b"\x7fELF"
    data[4] = 2 if bits == 64 else 1
    data[5] = 1
    struct.pack_into("<HH", data, 16, 3, 0x3E)
    if bits == 64:
        struct.pack_into("<Q", data, 24, 0x401000)
        struct.pack_into("<HHHHHH", data, 52, 64, 56, 3, 64, 5, 4)
    else:
        struct.pack_into("<I", data, 24, 0x8048000)
        struct.pack_into("<HHHHHH", data, 40, 52, 32, 2, 40, 4, 3)
    return bytes(data)


def pe_bytes():
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 128)
    data[128:132] = b"PE\x00\x00"
    struct.pack_into("<HHI", data, 132, 0x8664, 2, 1700000000)
    struct.pack_into("<H", data, 128 + 20, 240)       # optional header size
    struct.pack_into("<H", data, 128 + 22, 0x2002)    # dll + executable
    struct.pack_into("<H", data, 152, 0x20B)          # PE32+
    struct.pack_into("<I", data, 152 + 16, 0x1000)    # entry RVA
    sec = 152 + 240
    data[sec:sec + 5] = b".text"
    struct.pack_into("<III", data, sec + 8, 0x1000, 0x1000, 0x800)
    data[sec + 40:sec + 45] = b".rdata"[:6]
    return bytes(data)


def macho_bytes():
    return struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 12,
                       1000, 0, 0)


def macho_fat_bytes():
    return (struct.pack(">II", 0xCAFEBABE, 2)
            + struct.pack(">IIIII", 0x01000007, 3, 4096, 1000, 12)
            + struct.pack(">IIIII", 0x0100000C, 0, 8192, 2000, 14))


def gguf_bytes():
    def s(text):
        return struct.pack("<Q", len(text)) + text.encode()
    meta = (s("general.architecture") + struct.pack("<I", 8) + s("llama")
            + s("general.name") + struct.pack("<I", 8) + s("tiny-test")
            + s("llama.context_length") + struct.pack("<I", 4)
            + struct.pack("<I", 4096)
            + s("general.quantization_version") + struct.pack("<I", 4)
            + struct.pack("<I", 2))
    return b"GGUF" + struct.pack("<IQQ", 3, 42, 4) + meta


def safetensors_bytes():
    header = json.dumps({
        "__metadata__": {"format": "pt"},
        "weight": {"dtype": "F32", "shape": [4, 8],
                   "data_offsets": [0, 128]},
        "bias": {"dtype": "F16", "shape": [8], "data_offsets": [128, 144]},
    }).encode()
    return struct.pack("<Q", len(header)) + header + b"\x00" * 144


def asar_bytes():
    tree = {"files": {"package.json": {"size": 100, "offset": "0"},
                      "dist": {"files": {
                          "index.js": {"size": 500, "offset": "100"},
                          "native.node": {"size": 900, "unpacked": True}}}}}
    payload = json.dumps(tree).encode()
    header = struct.pack("<IIII", 4, len(payload) + 8, len(payload) + 4,
                         len(payload))
    return header + payload + b"x" * 600


def test_wasm_sections_and_name():
    out = parse_wasm(wasm_bytes())
    assert out["valid"] and out["version"] == 1
    assert out["section_names"] == ["type", "function", "export", "code",
                                    "custom"]
    assert out["has_name_section"] and out["exports"] == 1
    assert out["functions"] == 1


def test_wasm_bad_magic_and_truncated():
    assert not parse_wasm(b"nope")["valid"]
    assert not parse_wasm(b"\x00asm\x01\x00\x00\x00\x01\x7f\x00")["valid"]


def test_sqlite_header_fields():
    out = parse_sqlite(sqlite_bytes())
    assert out["valid"] and out["page_size"] == 4096
    assert out["database_pages"] == 10 and out["database_bytes"] == 40960
    assert out["text_encoding"] == "utf-8" and out["wal_mode"]
    assert out["user_version"] == 7


def test_sqlite_page_size_one_means_65536():
    data = bytearray(sqlite_bytes())
    struct.pack_into(">H", data, 16, 1)
    assert parse_sqlite(bytes(data))["page_size"] == 65536


def test_dex_header_fields():
    out = parse_dex(dex_bytes())
    assert out["valid"] and out["version"] == "035"
    assert out["string_ids"] == 100 and out["class_defs"] == 12
    assert out["endian"] == "little" and out["header_size"] == 112


def test_elf64_and_elf32():
    out = parse_elf(elf_bytes(64))
    assert out["valid"] and out["bits"] == 64
    assert out["machine"] == "x86-64" and out["type"] == "shared-object"
    assert out["entry_point"] == 0x401000 and out["section_headers"] == 5
    out32 = parse_elf(elf_bytes(32))
    assert out32["bits"] == 32 and out32["program_headers"] == 2


def test_pe_header_and_sections():
    out = parse_pe(pe_bytes())
    assert out["valid"] and out["machine"] == "x86-64"
    assert out["kind"] == "PE32+" and out["is_dll"]
    assert out["sections"][0]["name"] == ".text"
    assert out["entry_point_rva"] == 0x1000


def test_pe_dos_stub_only():
    data = bytearray(128)
    data[:2] = b"MZ"
    out = parse_pe(bytes(data))
    assert not out["valid"] and out["dos_stub_only"]


def test_macho_thin_and_fat():
    out = parse_macho(macho_bytes())
    assert out["valid"] and out["cpu"] == "arm64" and out["bits"] == 64
    assert out["filetype"] == "dylib" and out["load_commands"] == 12
    fat = parse_macho(macho_fat_bytes())
    assert fat["valid"] and fat["fat"] and fat["architecture_count"] == 2
    assert [a["cpu"] for a in fat["architectures"]] == ["x86-64", "arm64"]


def test_gguf_metadata():
    out = parse_gguf(gguf_bytes())
    assert out["valid"] and out["version"] == 3
    assert out["tensor_count"] == 42 and out["metadata_count"] == 4
    assert out["architecture"] == "llama" and out["model_name"] == "tiny-test"
    assert out["metadata"]["llama.context_length"] == 4096


def test_gguf_truncated_metadata_is_reported_not_raised():
    out = parse_gguf(gguf_bytes()[:40])
    assert not out["valid"] and "error" in out


def test_safetensors_header():
    out = parse_safetensors(safetensors_bytes())
    assert out["valid"] and out["tensor_count"] == 2
    assert out["dtypes"] == {"F32": 1, "F16": 1}
    assert out["parameter_count"] == 40
    assert out["metadata"] == {"format": "pt"}


def test_safetensors_bad_header():
    assert not parse_safetensors(struct.pack("<Q", 9999) + b"{}")["valid"]
    assert not parse_safetensors(struct.pack("<Q", 3) + b"no!")["valid"]


def test_asar_tree():
    out = parse_asar(asar_bytes())
    assert out["valid"] and out["file_count"] == 3
    assert out["has_package_json"] and out["unpacked_files"] == 1
    assert out["total_file_bytes"] == 1500
    assert "dist/index.js" in out["files_sample"]


def test_magic_detection_and_mismatch():
    assert format_for_magic(wasm_bytes()) == "wasm"
    assert format_for_magic(b"hello") is None
    fmt, source, ext = detect("photo.png", elf_bytes())
    assert (fmt, source, ext) == ("elf", "magic", "png")
    info = inspect_bytes(elf_bytes(), "photo.png")
    assert info["extension_mismatch"] is True


def test_inspect_bytes_dispatches_by_extension_for_asar():
    info = inspect_bytes(asar_bytes(), "app.asar")
    assert info["format"] == "electron-asar" and info["valid"]


def test_inspect_unknown_format_is_honest():
    info = inspect_bytes(b"plain text", "notes.txt")
    assert info["valid"] is None and "no binary header parser" in info["note"]
