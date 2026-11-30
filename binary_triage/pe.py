"""PE/COFF parser (PE32 and PE32+): headers, sections, imports, exports, overlay."""
import datetime
import struct

from .core import entropy
from .errors import ParseError

MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0x1C4: "ARM Thumb-2", 0xAA64: "AArch64", 0x200: "IA-64"}
SUBSYSTEMS = {
    1: "Native", 2: "Windows GUI", 3: "Windows console", 5: "OS/2 console", 7: "POSIX console",
    9: "Windows CE", 10: "EFI application", 11: "EFI boot driver", 12: "EFI runtime driver", 14: "Xbox",
}
DIR_EXPORT, DIR_IMPORT, DIR_SECURITY, DIR_DEBUG, DIR_CLR = 0, 1, 4, 6, 14
MAX_IMPORTS = 20000


def is_pe(data):
    if data[:2] != b"MZ" or len(data) < 0x40:
        return False
    off = struct.unpack_from("<I", data, 0x3C)[0]
    return off + 4 <= len(data) and data[off: off + 4] == b"PE\0\0"


def _cstr(data, off, limit=512):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\0", off, off + limit)
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("latin-1")


def parse_pe(data):
    if not is_pe(data):
        raise ParseError("not a PE file")
    warnings = []
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data):
        raise ParseError("truncated COFF header")
    machine, nsec, stamp, _symp, _nsym, optsize, chars = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    if optsize < 96 or opt + optsize > len(data):
        raise ParseError("truncated or missing optional header")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ParseError("unknown optional header magic 0x%x" % magic)
    pe32plus = magic == 0x20B
    linker = (data[opt + 2], data[opt + 3])
    entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
    image_base = struct.unpack_from("<Q" if pe32plus else "<I", data, opt + (24 if pe32plus else 28))[0]
    size_headers = struct.unpack_from("<I", data, opt + 60)[0]
    subsystem, dllchars = struct.unpack_from("<HH", data, opt + 68)
    dir_base = opt + (112 if pe32plus else 96)
    ndirs = struct.unpack_from("<I", data, dir_base - 4)[0]
    dirs = []
    for i in range(min(ndirs, 16)):
        o = dir_base + i * 8
        dirs.append(struct.unpack_from("<II", data, o) if o + 8 <= opt + optsize else (0, 0))
    dirs += [(0, 0)] * (16 - len(dirs))

    ts_iso = None
    if stamp:
        try:
            ts_iso = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            ts_iso = None

    kind = "DLL" if chars & 0x2000 else "EXE"
    if subsystem == 1:
        kind = "driver (native)" if kind == "EXE" else "native DLL"
    header = {
        "format": "PE",
        "class": "PE32+ (64-bit)" if pe32plus else "PE32 (32-bit)",
        "endianness": "little",
        "machine": MACHINES.get(machine, "unknown (0x%x)" % machine),
        "type": kind,
        "os_abi": "Windows",
        "subsystem": SUBSYSTEMS.get(subsystem, "unknown (%d)" % subsystem),
        "entry_point": entry_rva,
        "image_base": image_base,
        "timestamp": ts_iso,
        "linker_version": "%d.%d" % linker,
    }

    # ---- sections
    sec_off = opt + optsize
    sections = []
    for i in range(min(nsec, 96)):
        o = sec_off + i * 40
        if o + 40 > len(data):
            warnings.append("section table is truncated")
            break
        raw_name, vsize, va, rsize, rptr, _r, _l, _nr, _nl, ch = struct.unpack_from("<8sIIIIIIHHI", data, o)
        name = raw_name.rstrip(b"\0").decode("latin-1")
        in_file = rptr + rsize <= len(data)
        if rsize and not in_file:
            warnings.append("section %s raw data extends past the end of the file" % name)
        fl = "".join(c for bit, c in ((0x40000000, "R"), (0x80000000, "W"), (0x20000000, "X")) if ch & bit)
        sections.append({
            "index": i, "name": name, "type": "CODE" if ch & 0x20 else ("DATA" if ch & 0x40 else "OTHER"),
            "address": va, "virtual_size": vsize, "offset": rptr, "size": rsize, "flags": fl,
            "entropy": entropy(data[rptr: rptr + rsize]) if rsize and in_file else None,
            "wx": "W" in fl and "X" in fl,
        })

    def rva_to_off(rva):
        if rva < size_headers and rva < len(data):
            return rva
        for s in sections:
            span = max(s["virtual_size"], s["size"])
            if s["address"] <= rva < s["address"] + span:
                o = rva - s["address"] + s["offset"]
                return o if o < len(data) else None
        return None

    entry_section = None
    for s in sections:
        if s["address"] <= entry_rva < s["address"] + max(s["virtual_size"], s["size"]):
            entry_section = s
            break

    # ---- imports
    imports = []
    tsize = 8 if pe32plus else 4
    ordflag = 1 << (tsize * 8 - 1)
    ioff = rva_to_off(dirs[DIR_IMPORT][0]) if dirs[DIR_IMPORT][0] else None
    if ioff is not None:
        for k in range(1024):
            o = ioff + k * 20
            if o + 20 > len(data):
                warnings.append("import directory is truncated")
                break
            oft, _ts, _fw, name_rva, ft = struct.unpack_from("<IIIII", data, o)
            if not (oft or name_rva or ft):
                break
            no = rva_to_off(name_rva)
            dll = _cstr(data, no, 256) if no is not None else "?"
            to = rva_to_off(oft or ft)
            if to is None:
                continue
            for j in range(4096):
                p = to + j * tsize
                if p + tsize > len(data):
                    break
                val = struct.unpack_from("<Q" if pe32plus else "<I", data, p)[0]
                if val == 0:
                    break
                if val & ordflag:
                    imports.append({"library": dll, "name": "ordinal#%d" % (val & 0xFFFF)})
                else:
                    ho = rva_to_off(val & 0x7FFFFFFF)
                    imports.append({"library": dll, "name": _cstr(data, ho + 2) if ho is not None else "?"})
                if len(imports) >= MAX_IMPORTS:
                    break

    # ---- exports
    exports = []
    eoff = rva_to_off(dirs[DIR_EXPORT][0]) if dirs[DIR_EXPORT][0] else None
    if eoff is not None and eoff + 40 <= len(data):
        n_names, names_rva = struct.unpack_from("<II", data, eoff + 24)[0], struct.unpack_from("<I", data, eoff + 32)[0]
        no = rva_to_off(names_rva)
        if no is not None:
            for j in range(min(n_names, 20000)):
                if no + j * 4 + 4 > len(data):
                    break
                nm = rva_to_off(struct.unpack_from("<I", data, no + j * 4)[0])
                if nm is not None:
                    exports.append(_cstr(data, nm))

    # ---- hints
    hints = ["Linker version %d.%d" % linker]
    if b"Rich" in data[0x40:pe]:
        hints.append("MSVC-style Rich header present")
    if dirs[DIR_CLR][0]:
        hints.append(".NET managed assembly (CLR header)")
    if any(s["name"] in (".CRT", ".xdata") for s in sections) and any(s["name"].startswith("/") for s in sections):
        hints.append("MinGW-style section layout")
    if not dirs[DIR_DEBUG][0]:
        hints.append("no debug directory")

    # ---- overlay
    end = size_headers
    for s in sections:
        if s["size"]:
            end = max(end, s["offset"] + s["size"])
    end = min(end, len(data))
    sec_off_, sec_len = dirs[DIR_SECURITY]
    result = {
        "header": header,
        "sections": sections,
        "segments": [],
        "imports": imports,
        "exports": exports,
        "needed_libraries": sorted({i["library"] for i in imports}),
        "compiler_hints": hints,
        "stripped": False,
        "has_symtab": False,
        "has_section_headers": True,
        "exec_stack": False,
        "image_end": end,
        "certificate": {"offset": sec_off_, "size": sec_len} if sec_off_ else None,
        "entry_section": entry_section["name"] if entry_section else None,
        "entry_section_flags": entry_section["flags"] if entry_section else None,
        "dll_characteristics": dllchars,
        "warnings": warnings,
    }
    return result
