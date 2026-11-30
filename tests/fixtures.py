"""Build tiny synthetic ELF and PE files in memory. Hermetic: no real binaries, nothing executed."""
import hashlib
import struct


def random_bytes(n, seed=b"seed"):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(seed + i.to_bytes(4, "little")).digest()
        i += 1
    return out[:n]


def _align(buf, n):
    buf.extend(b"\0" * (-len(buf) % n))


# ------------------------------------------------------------------ ELF

def build_elf(bits=64, endian="<", machine=0x3E, etype=3, imports=("puts", "printf"), exports=("main",),
              text=None, rodata=b"hello world\0", comment=b"GCC: (Debian 12.2.0-14) 12.2.0",
              symtab=True, wx_section=False, rwx_segment=False, exec_stack=False,
              strip_sections=False, trailing=b"", needed=("libc.so.6",), interp="/lib64/ld-linux-x86-64.so.2",
              osabi=0):
    E, is64 = endian, bits == 64
    text = text if text is not None else (b"\x90" * 60 + b"\xc3" * 4)
    names = ["", ".interp", ".text", ".rodata", ".dynsym", ".dynstr", ".dynamic", ".comment"]
    if symtab:
        names += [".symtab", ".strtab"]
    names.append(".shstrtab")
    idx = {n: i for i, n in enumerate(names)}

    dynstr = bytearray(b"\0")
    offs = {}
    for n in list(imports) + list(exports) + list(needed):
        offs[n] = len(dynstr)
        dynstr += n.encode() + b"\0"

    def sym(nm, info, shndx):
        if is64:
            return struct.pack(E + "IBBHQQ", nm, info, 0, shndx, 0x1000, 0)
        return struct.pack(E + "IIIBBH", nm, 0x1000, 0, info, 0, shndx)

    dynsym = sym(0, 0, 0)
    for n in imports:
        dynsym += sym(offs[n], 0x12, 0)
    for n in exports:
        dynsym += sym(offs[n], 0x12, idx[".text"])
    dyn = b""
    for n in needed:
        dyn += struct.pack(E + ("qQ" if is64 else "iI"), 1, offs[n])
    dyn += struct.pack(E + ("qQ" if is64 else "iI"), 0, 0)

    shstr = bytearray(b"\0")
    name_off = {}
    for n in names[1:]:
        name_off[n] = len(shstr)
        shstr += n.encode() + b"\0"

    esz = 24 if is64 else 16
    blobs = {
        ".interp": interp.encode() + b"\0", ".text": text, ".rodata": rodata, ".dynsym": dynsym,
        ".dynstr": bytes(dynstr), ".dynamic": dyn, ".comment": comment + b"\0", ".shstrtab": bytes(shstr),
        ".symtab": sym(0, 0, 0) + sym(1, 0x12, idx[".text"]), ".strtab": b"\0main\0",
    }
    meta = {  # type, flags, link, entsize
        ".interp": (1, 2, 0, 0), ".text": (1, 2 | 4 | (1 if wx_section else 0), 0, 0), ".rodata": (1, 2, 0, 0),
        ".dynsym": (11, 2, idx[".dynstr"], esz), ".dynstr": (3, 2, 0, 0),
        ".dynamic": (6, 3, idx[".dynstr"], 16 if is64 else 8), ".comment": (1, 0, 0, 1),
        ".symtab": (2, 0, idx.get(".strtab", 0), esz), ".strtab": (3, 0, 0, 0), ".shstrtab": (3, 0, 0, 0),
    }
    ehsize, phentsize, shentsize = (64, 56, 64) if is64 else (52, 32, 40)
    phnum = 3 if interp else 2
    buf = bytearray(b"\0" * (ehsize + phnum * phentsize))
    placed = {}
    for n in names[1:]:
        _align(buf, 8)
        placed[n] = len(buf)
        buf += blobs[n]
    _align(buf, 8)
    shoff = len(buf)

    def shdr(nm, typ, flags, off, size, link, entsize):
        if is64:
            return struct.pack(E + "IIQQQQIIQQ", nm, typ, flags, 0x400000 + off, off, size, link, 0, 8, entsize)
        return struct.pack(E + "IIIIIIIIII", nm, typ, flags, 0x400000 + off, off, size, link, 0, 8, entsize)

    if not strip_sections:
        buf += shdr(0, 0, 0, 0, 0, 0, 0)
        for n in names[1:]:
            t, fl, link, es = meta[n]
            buf += shdr(name_off[n], t, fl, placed[n], len(blobs[n]), link, es)
    image_end = len(buf)

    def phdr(ptype, flags, off, filesz):
        if is64:
            return struct.pack(E + "IIQQQQQQ", ptype, flags, off, 0x400000 + off, 0x400000 + off, filesz, filesz, 0x1000)
        return struct.pack(E + "IIIIIIII", ptype, off, 0x400000 + off, 0x400000 + off, filesz, filesz, flags, 0x1000)

    ph = b""
    if interp:
        ph += phdr(3, 4, placed[".interp"], len(blobs[".interp"]))
    ph += phdr(1, 7 if rwx_segment else 5, 0, image_end)
    ph += phdr(0x6474E551, 7 if exec_stack else 6, 0, 0)
    buf[ehsize: ehsize + len(ph)] = ph

    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if E == "<" else 2, 1, osabi]) + b"\0" * 8
    nsec = 0 if strip_sections else len(names)
    fmt = E + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH")
    hdr = ident + struct.pack(fmt, etype, machine, 1, 0x401000, ehsize, 0 if strip_sections else shoff, 0,
                              ehsize, phentsize, phnum, shentsize, nsec, 0 if strip_sections else idx[".shstrtab"])
    buf[0:len(hdr)] = hdr
    return bytes(buf) + trailing


# ------------------------------------------------------------------- PE

def build_pe(pe64=False, machine=None, dll=False, subsystem=3, imports=None, exports=(), text=None,
             entry_rva=0x1000, data_flags=0xC0000040, extra_sections=(), overlay=b"", signature=False,
             rich=False, strings=b"", linker=(14, 0), timestamp=1700000000, text_flags=0x60000020):
    """imports: dict dll -> [function names, or '#12' for ordinal 12]."""
    imports = imports if imports is not None else {"KERNEL32.dll": ["ExitProcess", "GetStdHandle"]}
    machine = machine or (0x8664 if pe64 else 0x14C)
    tsize = 8 if pe64 else 4
    text = text if text is not None else (b"\x90" * 100 + b"\xc3")
    rdata_rva = 0x2000

    dlls = list(imports.items())
    cur = 20 * (len(dlls) + 1)
    plan = []
    for dname_, fns in dlls:
        ilt = cur
        cur += tsize * (len(fns) + 1)
        noffs = []
        for fn in fns:
            if fn.startswith("#"):
                noffs.append(None)
                continue
            noffs.append(cur)
            cur += 2 + len(fn) + 1
            cur += cur % 2
        dname = cur
        cur += len(dname_) + 1
        plan.append((dname_, fns, ilt, noffs, dname))
    ibuf = bytearray(cur)
    for k, (dname_, fns, ilt, noffs, dname) in enumerate(plan):
        struct.pack_into("<IIIII", ibuf, k * 20, rdata_rva + ilt, 0, 0, rdata_rva + dname, rdata_rva + ilt)
        for j, (fn, no) in enumerate(zip(fns, noffs)):
            if no is None:
                val = int(fn[1:]) | (1 << (tsize * 8 - 1))
            else:
                val = rdata_rva + no
                ibuf[no + 2: no + 2 + len(fn) + 1] = fn.encode() + b"\0"
            struct.pack_into("<Q" if pe64 else "<I", ibuf, ilt + j * tsize, val)
        ibuf[dname: dname + len(dname_) + 1] = dname_.encode() + b"\0"
    rdata = bytearray(ibuf)
    export_rva = export_size = 0
    if exports:
        _align(rdata, 4)
        base = len(rdata)
        export_rva, n = rdata_rva + base, len(exports)
        rdata += b"\0" * (40 + n * 10)
        strs = bytearray()
        str_base = base + 40 + n * 10
        name_rvas = []
        for e_ in exports:
            name_rvas.append(rdata_rva + str_base + len(strs))
            strs += e_.encode() + b"\0"
        dllname_rva = rdata_rva + str_base + len(strs)
        strs += b"sample.dll\0"
        fa, na, oa = base + 40, base + 40 + 4 * n, base + 40 + 8 * n
        struct.pack_into("<IIHHIIIIIII", rdata, base, 0, 0, 0, 0, dllname_rva, 1, n, n,
                         rdata_rva + fa, rdata_rva + na, rdata_rva + oa)
        for j in range(n):
            struct.pack_into("<I", rdata, fa + 4 * j, 0x1000)
            struct.pack_into("<I", rdata, na + 4 * j, name_rvas[j])
            struct.pack_into("<H", rdata, oa + 2 * j, j)
        rdata += strs
        export_size = len(rdata) - base
    rdata += strings

    secs = [(".text", 0x1000, text, text_flags), (".rdata", rdata_rva, bytes(rdata), 0x40000040),
            (".data", 0x3000, b"data" * 8, data_flags)]
    rva = 0x4000
    for name, content, flags, vsize in extra_sections:
        secs.append((name, rva, content, flags, vsize) if vsize else (name, rva, content, flags))
        rva += 0x1000 * max(1, ((vsize or len(content)) + 0xFFF) // 0x1000)

    optsize = 240 if pe64 else 224
    headers_size = 0x400
    sec_table = 0x80 + 24 + optsize
    body = bytearray()
    rows = []
    raw_ptr = headers_size
    for s in secs:
        name, srva, content, flags = s[:4]
        vsize = s[4] if len(s) > 4 else len(content)
        rawsz = (len(content) + 0x1FF) // 0x200 * 0x200 if content else 0
        rows.append((name, vsize, srva, rawsz, raw_ptr if rawsz else 0, flags))
        body += content + b"\0" * (rawsz - len(content))
        raw_ptr += rawsz
    last = rows[-1]
    size_of_image = last[2] + (last[1] + 0xFFF) // 0x1000 * 0x1000

    cert = b""
    if signature:
        cert = b"\x30\x82" + random_bytes(300, b"cert")
        overlay = cert
    dirs = [(0, 0)] * 16
    if exports:
        dirs[0] = (export_rva, export_size)
    if imports:
        dirs[1] = (rdata_rva, 20 * (len(dlls) + 1))
    if signature:
        dirs[4] = (headers_size + len(body), len(cert))

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    if rich:
        dos[0x40:0x44] = b"DanS"
        dos[0x70:0x74] = b"Rich"
    coff = struct.pack("<HHIIIHH", machine, len(rows), timestamp, 0, 0, optsize, 0x2000 | 0x2 if dll else 0x2 | 0x100)
    opt = bytearray(optsize)
    struct.pack_into("<HBB", opt, 0, 0x20B if pe64 else 0x10B, linker[0], linker[1])
    struct.pack_into("<I", opt, 16, entry_rva)
    if pe64:
        struct.pack_into("<Q", opt, 24, 0x140000000)
    else:
        struct.pack_into("<I", opt, 28, 0x400000)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<I", opt, 56, size_of_image)
    struct.pack_into("<I", opt, 60, headers_size)
    struct.pack_into("<HH", opt, 68, subsystem, 0x8140)
    base = 108 if pe64 else 92
    struct.pack_into("<I", opt, base, 16)
    for i, (a, b) in enumerate(dirs):
        struct.pack_into("<II", opt, base + 4 + i * 8, a, b)
    table = b"".join(struct.pack("<8sIIIIIIHHI", n.encode(), vs, r, rs, rp, 0, 0, 0, 0, fl)
                     for n, vs, r, rs, rp, fl in rows)
    head = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + table
    head += b"\0" * (headers_size - len(head))
    assert len(head) == headers_size and sec_table + len(table) <= headers_size
    return head + bytes(body) + overlay
