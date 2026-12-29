"""Real header parsers for shipped binary artifacts.

Each parser reads only the header structures documented for the format
and returns plain data. Nothing here executes, loads or rewrites the
binary. Truncated or malformed input returns valid=False with a reason
instead of raising, because audit runs over folders the owner may not
fully trust yet.
"""
import json
import struct
from pathlib import Path

from .formats import detect

WASM_SECTIONS = {0: "custom", 1: "type", 2: "import", 3: "function",
                 4: "table", 5: "memory", 6: "global", 7: "export",
                 8: "start", 9: "element", 10: "code", 11: "data",
                 12: "data-count", 13: "tag"}
ELF_MACHINES = {0x03: "x86", 0x28: "arm", 0x3E: "x86-64", 0xB7: "aarch64",
                0xF3: "risc-v", 0x08: "mips", 0x14: "powerpc",
                0x15: "powerpc64", 0x02: "sparc"}
PE_MACHINES = {0x014c: "x86", 0x8664: "x86-64", 0x01c0: "arm",
               0xaa64: "arm64", 0x0200: "ia64"}
MACHO_CPUS = {7: "x86", 0x01000007: "x86-64", 12: "arm",
              0x0100000C: "arm64", 18: "powerpc"}
MACHO_FILETYPES = {1: "object", 2: "executable", 6: "dylib", 8: "bundle",
                   10: "dsym"}
GGUF_TYPES = {0: ("uint8", "<B"), 1: ("int8", "<b"), 2: ("uint16", "<H"),
              3: ("int16", "<h"), 4: ("uint32", "<I"), 5: ("int32", "<i"),
              6: ("float32", "<f"), 7: ("bool", "<?"),
              10: ("uint64", "<Q"), 11: ("int64", "<q"),
              12: ("float64", "<d")}


def _bad(fmt, reason):
    return {"format": fmt, "valid": False, "error": reason}


def _leb128(data, pos):
    """Unsigned LEB128, as used by WASM section sizes."""
    result, shift = 0, 0
    while pos < len(data) and shift < 64:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
    raise ValueError("truncated LEB128")


def parse_wasm(data):
    if len(data) < 8 or data[:4] != b"\x00asm":
        return _bad("wasm", "missing wasm magic")
    version = struct.unpack_from("<I", data, 4)[0]
    sections, pos = [], 8
    try:
        while pos < len(data):
            section_id = data[pos]
            pos += 1
            size, pos = _leb128(data, pos)
            entry = {"id": section_id,
                     "name": WASM_SECTIONS.get(section_id, "unknown"),
                     "size": size, "offset": pos}
            if section_id == 0 and size > 0:
                name_len, name_pos = _leb128(data, pos)
                entry["custom_name"] = data[
                    name_pos:name_pos + name_len].decode(errors="replace")
            if section_id in (1, 2, 3, 7, 10) and size > 0:
                count, _ = _leb128(data, pos)
                entry["count"] = count
            if pos + size > len(data):
                raise ValueError("section extends past end of file")
            sections.append(entry)
            pos += size
            if len(sections) > 64:
                break
    except (ValueError, IndexError):
        return {"format": "wasm", "valid": False, "version": version,
                "sections": sections, "error": "truncated section table"}
    names = [s["name"] for s in sections]
    return {"format": "wasm", "valid": True, "version": version,
            "sections": sections, "section_names": names,
            "has_name_section": any(s.get("custom_name") == "name"
                                    for s in sections),
            "exports": next((s.get("count", 0) for s in sections
                             if s["id"] == 7), 0),
            "functions": next((s.get("count", 0) for s in sections
                               if s["id"] == 3), 0)}


def parse_sqlite(data):
    if len(data) < 100 or data[:16] != b"SQLite format 3\x00":
        return _bad("sqlite", "missing sqlite header string")
    page_size = struct.unpack_from(">H", data, 16)[0]
    if page_size == 1:
        page_size = 65536
    encoding = {1: "utf-8", 2: "utf-16le", 3: "utf-16be"}.get(
        struct.unpack_from(">I", data, 56)[0], "unknown")
    pages = struct.unpack_from(">I", data, 28)[0]
    return {"format": "sqlite", "valid": True, "page_size": page_size,
            "write_version": data[18], "read_version": data[19],
            "reserved_bytes_per_page": data[20],
            "change_counter": struct.unpack_from(">I", data, 24)[0],
            "database_pages": pages,
            "database_bytes": pages * page_size,
            "freelist_pages": struct.unpack_from(">I", data, 36)[0],
            "schema_cookie": struct.unpack_from(">I", data, 40)[0],
            "schema_format": struct.unpack_from(">I", data, 44)[0],
            "text_encoding": encoding,
            "user_version": struct.unpack_from(">I", data, 60)[0],
            "application_id": struct.unpack_from(">I", data, 68)[0],
            "wal_mode": data[18] == 2 and data[19] == 2}


def parse_dex(data):
    if len(data) < 112 or data[:4] != b"dex\n":
        return _bad("android-dex", "missing dex magic")
    u32 = lambda off: struct.unpack_from("<I", data, off)[0]  # noqa: E731
    return {"format": "android-dex", "valid": True,
            "version": data[4:7].decode(errors="replace"),
            "checksum": u32(8),
            "signature_sha1": data[12:32].hex(),
            "file_size": u32(32), "header_size": u32(36),
            "endian": "little" if u32(40) == 0x12345678 else "big-or-other",
            "string_ids": u32(56), "type_ids": u32(64),
            "proto_ids": u32(72), "field_ids": u32(80),
            "method_ids": u32(88), "class_defs": u32(96),
            "data_size": u32(104)}


def parse_elf(data):
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return _bad("elf", "missing elf magic")
    bits = {1: 32, 2: 64}.get(data[4], 0)
    endian = "<" if data[5] == 1 else ">"
    if not bits:
        return _bad("elf", "unknown elf class byte")
    e_type, machine = struct.unpack_from(endian + "HH", data, 16)
    if bits == 64:
        entry, phoff, shoff = struct.unpack_from(endian + "QQQ", data, 24)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(endian + "HHHHHH", data, 52)
    else:
        entry, phoff, shoff = struct.unpack_from(endian + "III", data, 24)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = \
            struct.unpack_from(endian + "HHHHHH", data, 40)
    return {"format": "elf", "valid": True, "bits": bits,
            "endian": "little" if endian == "<" else "big",
            "osabi": data[7],
            "type": {1: "relocatable", 2: "executable", 3: "shared-object",
                     4: "core"}.get(e_type, e_type),
            "machine": ELF_MACHINES.get(machine, hex(machine)),
            "entry_point": entry, "program_headers": phnum,
            "section_headers": shnum, "header_size": ehsize,
            "stripped_guess": shnum == 0}


def parse_pe(data):
    if len(data) < 64 or data[:2] != b"MZ":
        return _bad("pe", "missing MZ magic")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return {"format": "pe", "valid": False,
                "error": "MZ stub without a PE signature",
                "dos_stub_only": True}
    machine, num_sections, timestamp = struct.unpack_from(
        "<HHI", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    characteristics = struct.unpack_from("<H", data, pe_off + 22)[0]
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0] if opt + 2 <= len(data) else 0
    kind = {0x10B: "PE32", 0x20B: "PE32+", 0x107: "ROM"}.get(magic, "unknown")
    entry = struct.unpack_from("<I", data, opt + 16)[0] \
        if opt + 20 <= len(data) else 0
    sections = []
    sec_off = opt + opt_size
    for i in range(min(num_sections, 96)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].split(b"\x00")[0].decode(errors="replace")
        vsize, vaddr, raw_size = struct.unpack_from("<III", data, off + 8)
        sections.append({"name": name, "virtual_size": vsize,
                         "virtual_address": vaddr, "raw_size": raw_size})
    return {"format": "pe", "valid": True,
            "machine": PE_MACHINES.get(machine, hex(machine)),
            "kind": kind, "sections": sections,
            "section_count": num_sections, "timestamp": timestamp,
            "entry_point_rva": entry,
            "is_dll": bool(characteristics & 0x2000),
            "is_executable": bool(characteristics & 0x0002)}


def parse_macho(data):
    if len(data) < 28:
        return _bad("macho", "file too small for a mach-o header")
    magic = data[:4]
    if magic == b"\xca\xfe\xba\xbe":
        if len(data) < 8:
            return _bad("macho-fat", "truncated fat header")
        narch = struct.unpack_from(">I", data, 4)[0]
        arches = []
        for i in range(min(narch, 16)):
            off = 8 + i * 20
            if off + 20 > len(data):
                break
            cpu, _, offset, size, align = struct.unpack_from(
                ">IIIII", data, off)
            arches.append({"cpu": MACHO_CPUS.get(cpu, hex(cpu)),
                           "offset": offset, "size": size, "align": align})
        return {"format": "macho-fat", "valid": True, "fat": True,
                "architectures": arches, "architecture_count": narch}
    endian = {b"\xfe\xed\xfa\xce": ">", b"\xfe\xed\xfa\xcf": ">",
              b"\xce\xfa\xed\xfe": "<", b"\xcf\xfa\xed\xfe": "<"}.get(magic)
    if endian is None:
        return _bad("macho", "missing mach-o magic")
    bits = 64 if magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") else 32
    cpu, _sub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        endian + "IIIIII", data, 4)
    return {"format": "macho", "valid": True, "fat": False, "bits": bits,
            "endian": "little" if endian == "<" else "big",
            "cpu": MACHO_CPUS.get(cpu, hex(cpu)),
            "filetype": MACHO_FILETYPES.get(filetype, filetype),
            "load_commands": ncmds, "load_commands_bytes": sizeofcmds,
            "flags": flags}


def _gguf_string(data, pos):
    length = struct.unpack_from("<Q", data, pos)[0]
    pos += 8
    if length > 1_000_000 or pos + length > len(data):
        raise ValueError("gguf string out of bounds")
    return data[pos:pos + length].decode(errors="replace"), pos + length


def _gguf_value(data, pos, vtype):
    if vtype == 8:
        return _gguf_string(data, pos)
    if vtype == 9:
        elem_type = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        count = struct.unpack_from("<Q", data, pos)[0]
        pos += 8
        values = []
        for _ in range(min(count, 32)):
            value, pos = _gguf_value(data, pos, elem_type)
            values.append(value)
        # Skip any remaining elements we did not keep.
        for _ in range(max(0, count - 32)):
            _, pos = _gguf_value(data, pos, elem_type)
        return values, pos
    if vtype not in GGUF_TYPES:
        raise ValueError(f"unknown gguf value type {vtype}")
    fmt = GGUF_TYPES[vtype][1]
    size = struct.calcsize(fmt)
    return struct.unpack_from(fmt, data, pos)[0], pos + size


def parse_gguf(data):
    if len(data) < 24 or data[:4] != b"GGUF":
        return _bad("gguf", "missing GGUF magic")
    version = struct.unpack_from("<I", data, 4)[0]
    tensor_count, kv_count = struct.unpack_from("<QQ", data, 8)
    metadata, pos = {}, 24
    try:
        for _ in range(min(kv_count, 512)):
            key, pos = _gguf_string(data, pos)
            vtype = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            value, pos = _gguf_value(data, pos, vtype)
            if isinstance(value, str) and len(value) > 200:
                value = value[:200] + "..."
            metadata[key] = value
    except (ValueError, struct.error, IndexError) as exc:
        return {"format": "gguf", "valid": False, "version": version,
                "tensor_count": tensor_count, "metadata": metadata,
                "error": f"metadata parse stopped: {exc}"}
    return {"format": "gguf", "valid": True, "version": version,
            "tensor_count": tensor_count, "metadata_count": kv_count,
            "metadata": metadata,
            "architecture": metadata.get("general.architecture"),
            "model_name": metadata.get("general.name")}


def parse_safetensors(data):
    if len(data) < 8:
        return _bad("safetensors", "file too small")
    header_len = struct.unpack_from("<Q", data, 0)[0]
    if header_len > 100_000_000 or 8 + header_len > len(data):
        return _bad("safetensors", "header length out of bounds")
    try:
        header = json.loads(data[8:8 + header_len])
    except (ValueError, UnicodeDecodeError):
        return _bad("safetensors", "header is not JSON")
    tensors = {k: v for k, v in header.items() if k != "__metadata__"}
    dtypes, parameters = {}, 0
    for info in tensors.values():
        if not isinstance(info, dict):
            continue
        dtypes[info.get("dtype", "?")] = dtypes.get(info.get("dtype", "?"), 0) + 1
        count = 1
        for dim in info.get("shape", []):
            count *= dim
        parameters += count if info.get("shape") else 1
    return {"format": "safetensors", "valid": True,
            "tensor_count": len(tensors), "dtypes": dtypes,
            "parameter_count": parameters,
            "metadata": header.get("__metadata__", {}),
            "tensor_names_sample": sorted(tensors)[:10],
            "header_bytes": header_len}


def parse_asar(data):
    """Electron ASAR: a Chromium pickle wrapping a JSON file tree."""
    if len(data) < 16:
        return _bad("electron-asar", "file too small for an asar header")
    header_size = struct.unpack_from("<I", data, 4)[0]
    json_len = struct.unpack_from("<I", data, 12)[0]
    if json_len > 100_000_000 or 16 + json_len > len(data):
        return _bad("electron-asar", "asar header length out of bounds")
    try:
        tree = json.loads(data[16:16 + json_len])
    except (ValueError, UnicodeDecodeError):
        return _bad("electron-asar", "asar header is not JSON")
    files, total_bytes, unpacked = [], 0, 0

    def walk(node, prefix):
        nonlocal total_bytes, unpacked
        for name, child in (node.get("files") or {}).items():
            rel = f"{prefix}{name}"
            if isinstance(child, dict) and "files" in child:
                walk(child, rel + "/")
            elif isinstance(child, dict):
                files.append(rel)
                total_bytes += int(child.get("size", 0) or 0)
                unpacked += 1 if child.get("unpacked") else 0

    walk(tree, "")
    return {"format": "electron-asar", "valid": True,
            "header_size": header_size, "file_count": len(files),
            "total_file_bytes": total_bytes, "unpacked_files": unpacked,
            "files_sample": files[:20],
            "has_package_json": "package.json" in files}


PARSERS = {"wasm": parse_wasm, "sqlite": parse_sqlite,
           "android-dex": parse_dex, "elf": parse_elf, "pe": parse_pe,
           "macho": parse_macho, "macho-fat": parse_macho,
           "gguf": parse_gguf, "safetensors": parse_safetensors,
           "electron-asar": parse_asar}

# How much of a file to read for header parsing. Headers live at the
# start, except PE section tables and GGUF metadata, both still near
# the start for normal files. 4 MiB is generous and bounded.
READ_LIMIT = 4 * 1024 * 1024


def inspect_bytes(data, name=""):
    fmt, source, ext_fmt = detect(name or "file", data[:64])
    if ext_fmt in ("safetensors", "electron-asar"):
        fmt, source = ext_fmt, "extension"
    parser = PARSERS.get(fmt)
    if parser is None:
        return {"format": fmt, "valid": None,
                "note": "no binary header parser for this format",
                "detected_by": source, "extension_format": ext_fmt}
    result = parser(data)
    result["detected_by"] = source
    result["extension_format"] = ext_fmt
    result["extension_mismatch"] = bool(
        source == "magic" and ext_fmt not in ("other", fmt, "binary"))
    return result


def inspect_file(path):
    p = Path(path)
    with open(p, "rb") as fh:
        data = fh.read(READ_LIMIT)
    result = inspect_bytes(data, p.name)
    result["file"] = str(p)
    result["bytes"] = p.stat().st_size
    return result
