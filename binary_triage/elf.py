"""ELF header, section, segment and symbol parser. Pure struct reads, bounds checked."""
import struct

from .core import entropy
from .errors import ParseError

MACHINES = {
    0x02: "SPARC", 0x03: "x86", 0x08: "MIPS", 0x14: "PowerPC", 0x15: "PowerPC64", 0x16: "S390",
    0x28: "ARM", 0x2B: "SPARC V9", 0x3E: "x86-64", 0xB7: "AArch64", 0xF3: "RISC-V",
}
TYPES = {0: "NONE", 1: "REL (relocatable)", 2: "EXEC (executable)", 3: "DYN (shared object / PIE)", 4: "CORE"}
OSABI = {0: "UNIX System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux", 6: "Solaris", 9: "FreeBSD", 12: "OpenBSD"}
SEG_TYPES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP", 4: "PT_NOTE", 5: "PT_SHLIB", 6: "PT_PHDR",
    7: "PT_TLS", 0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK", 0x6474E552: "PT_GNU_RELRO",
    0x6474E553: "PT_GNU_PROPERTY",
}
SEC_TYPES = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE",
    8: "NOBITS", 9: "REL", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
}
SHT_SYMTAB, SHT_DYNAMIC, SHT_NOBITS, SHT_DYNSYM = 2, 6, 8, 11
MAX_SECTIONS = 4096
MAX_SYMBOLS = 100000


def is_elf(data):
    return data[:4] == b"\x7fELF"


def _cstr(data, off, limit=4096):
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\0", off, off + limit)
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("latin-1")


def _flags_str(flags, table):
    return "".join(ch for bit, ch in table if flags & bit)


def parse_elf(data):
    if len(data) < 52 or not is_elf(data):
        raise ParseError("not an ELF file")
    cls, enc = data[4], data[5]
    if cls not in (1, 2):
        raise ParseError("invalid ELF class %d" % cls)
    if enc not in (1, 2):
        raise ParseError("invalid ELF data encoding %d" % enc)
    e = "<" if enc == 1 else ">"
    is64 = cls == 2
    warnings = []
    if is64:
        if len(data) < 64:
            raise ParseError("truncated ELF64 header")
        fmt = e + "HHIQQQIHHHHHH"
    else:
        fmt = e + "HHIIIIIHHHHHH"
    (etype, machine, _ver, entry, phoff, shoff, _fl, _ehsize, phentsize, phnum,
     shentsize, shnum, shstrndx) = struct.unpack_from(fmt, data, 16)

    header = {
        "format": "ELF",
        "class": "64-bit" if is64 else "32-bit",
        "endianness": "little" if enc == 1 else "big",
        "machine": MACHINES.get(machine, "unknown (0x%x)" % machine),
        "type": TYPES.get(etype, "unknown (%d)" % etype),
        "os_abi": OSABI.get(data[7], "unknown (%d)" % data[7]),
        "entry_point": entry,
    }

    # ---- segments
    segments = []
    interp = None
    seg_fmt = e + ("IIQQQQQQ" if is64 else "IIIIIIII")
    seg_size = struct.calcsize(seg_fmt)
    if phnum and phoff and phentsize >= seg_size and phnum <= MAX_SECTIONS:
        if phoff + phnum * phentsize > len(data):
            warnings.append("program header table extends past the end of the file")
        else:
            for i in range(phnum):
                v = struct.unpack_from(seg_fmt, data, phoff + i * phentsize)
                if is64:
                    ptype, pflags, off, vaddr, _pa, filesz, memsz, _al = v
                else:
                    ptype, off, vaddr, _pa, filesz, memsz, pflags, _al = v
                flags = _flags_str(pflags, ((4, "R"), (2, "W"), (1, "X")))
                seg = {
                    "type": SEG_TYPES.get(ptype, "0x%x" % ptype), "offset": off, "vaddr": vaddr,
                    "file_size": filesz, "mem_size": memsz, "flags": flags,
                    "wx": "W" in flags and "X" in flags,
                }
                segments.append(seg)
                if ptype == 3 and off < len(data):
                    interp = _cstr(data, off, max(1, min(filesz, 512)))

    # ---- sections
    sections = []
    raw_sections = []
    sec_fmt = e + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII")
    sec_size = struct.calcsize(sec_fmt)
    has_section_headers = False
    if shoff and shnum and shentsize >= sec_size and shnum <= MAX_SECTIONS:
        if shoff + shnum * shentsize > len(data):
            warnings.append("section header table extends past the end of the file")
        else:
            has_section_headers = True
            for i in range(shnum):
                raw_sections.append(struct.unpack_from(sec_fmt, data, shoff + i * shentsize))
    elif shoff == 0 or shnum == 0:
        warnings.append("no section header table (stripped by a packer or hand-built binary)")

    names_blob = b""
    if raw_sections and 0 < shstrndx < len(raw_sections):
        r = raw_sections[shstrndx]
        if r[4] + r[5] <= len(data):
            names_blob = data[r[4]: r[4] + r[5]]
    for i, r in enumerate(raw_sections):
        name_i, stype, flags, addr, off, size, link, info, _al, entsize = r
        name = _cstr(names_blob, name_i, 256) if names_blob else ""
        data_ok = stype != SHT_NOBITS and off + size <= len(data)
        if stype != SHT_NOBITS and not data_ok and stype != 0:
            warnings.append("section %s extends past the end of the file" % (name or i))
        fl = _flags_str(flags, ((1, "W"), (2, "A"), (4, "X")))
        sections.append({
            "index": i, "name": name, "type": SEC_TYPES.get(stype, "0x%x" % stype), "address": addr,
            "offset": off, "size": size, "flags": fl,
            "entropy": entropy(data[off: off + size]) if data_ok and size else None,
            "wx": "W" in fl and "X" in fl,
        })

    def sec_bytes(idx):
        if 0 <= idx < len(raw_sections):
            r = raw_sections[idx]
            if r[1] != SHT_NOBITS and r[4] + r[5] <= len(data):
                return data[r[4]: r[4] + r[5]]
        return b""

    # ---- symbols
    imports, exports = [], []
    has_symtab = False
    symtab_count = 0
    sym_fmt = e + ("IBBHQQ" if is64 else "IIIBBH")
    sym_size = struct.calcsize(sym_fmt)
    for r in raw_sections:
        stype, link = r[1], r[6]
        if stype == SHT_SYMTAB:
            has_symtab = True
            symtab_count = r[5] // sym_size if r[5] else 0
        if stype != SHT_DYNSYM:
            continue
        blob, strs = sec_bytes(raw_sections.index(r)), sec_bytes(link)
        count = min(len(blob) // sym_size, MAX_SYMBOLS)
        for k in range(1, count):
            v = struct.unpack_from(sym_fmt, blob, k * sym_size)
            if is64:
                nm, info, _o, shndx, value, _sz = v
            else:
                nm, value, _sz, info, _o, shndx = v
            name = _cstr(strs, nm, 512)
            if not name:
                continue
            bind, styp = info >> 4, info & 0xF
            if shndx == 0:
                imports.append(name)
            elif bind in (1, 2) and styp in (1, 2) and shndx < 0xFF00:
                exports.append(name)

    needed = []
    for r in raw_sections:
        if r[1] == SHT_DYNAMIC:
            blob, strs = sec_bytes(raw_sections.index(r)), sec_bytes(r[6])
            esz = 16 if is64 else 8
            for k in range(len(blob) // esz):
                tag, val = struct.unpack_from(e + ("qQ" if is64 else "iI"), blob, k * esz)
                if tag == 1:
                    needed.append(_cstr(strs, val, 256))
                elif tag == 0:
                    break

    comments = []
    hints = []
    for s in sections:
        if s["name"] == ".comment":
            raw = sec_bytes(s["index"])
            comments = [c.decode("latin-1") for c in raw.split(b"\0") if c.strip()]
        if s["name"] == ".note.go.buildid":
            hints.append("Go toolchain (.note.go.buildid)")
        if s["name"] in (".gopclntab", ".go.buildinfo"):
            hints.append("Go toolchain (%s)" % s["name"])
        if s["name"] == ".rustc":
            hints.append("Rust (.rustc section)")
    for c in comments:
        hints.append("Compiler comment: " + c)
    if interp:
        hints.append("Interpreter: " + interp)
        if "musl" in interp:
            hints.append("musl libc")
        elif "ld-linux" in interp:
            hints.append("glibc dynamic linking")

    # ---- end of image data, for trailing-data detection
    end = 0
    for s in sections:
        if s["type"] != "NOBITS" and s["type"] != "NULL":
            end = max(end, s["offset"] + s["size"])
    for g in segments:
        end = max(end, g["offset"] + g["file_size"])
    if has_section_headers:
        end = max(end, shoff + shnum * shentsize)
    if phnum and phoff:
        end = max(end, phoff + phnum * phentsize)
    end = min(end, len(data)) if end else 0

    exec_stack = any(g["type"] == "PT_GNU_STACK" and "X" in g["flags"] for g in segments)
    return {
        "header": header,
        "sections": sections,
        "segments": segments,
        "imports": [{"library": "", "name": n} for n in imports],
        "exports": exports,
        "needed_libraries": needed,
        "compiler_hints": hints,
        "stripped": has_section_headers and not has_symtab,
        "has_symtab": has_symtab,
        "symtab_entries": symtab_count,
        "has_section_headers": has_section_headers,
        "exec_stack": exec_stack,
        "image_end": end,
        "warnings": warnings,
    }
