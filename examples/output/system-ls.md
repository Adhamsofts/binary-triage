# Binary triage report: ls

> **Static analysis only.** The sample was read as bytes and never executed, loaded or disassembled. Findings are heuristics, not proof of malicious or benign behaviour.
> The sample was never executed. Analyse only files you have the right to analyse.

## Summary

**Verdict: STRIPPED.** ELF 64-bit x86-64 looks like a normal executable with symbols stripped.

- No symbol table (.symtab): stripped, as most release builds are
- No packer markers, no writable+executable sections, no high-entropy code, no suspicious API combinations

_Heuristic triage from static structure only. It is not a malware verdict._

## File

| Field | Value |
|---|---|
| Name | `ls` |
| Size | 138216 bytes |
| SHA-256 | `f32928d242847a04a474f71e23e65e6e35414cd7fc2cf29aaba12e6b39a26442` |
| MD5 | `95f5b7f398fe64a91da476b136356981` |
| Format | ELF, 64-bit, little endian |
| Machine | x86-64 |
| Type | DYN (shared object / PIE) |
| OS / ABI | UNIX System V |
| Entry point | `0x6aa0` |

### Compiler, packer and runtime hints

- Interpreter: /lib64/ld-linux-x86-64.so.2
- glibc dynamic linking

## Sections

| Name | Size | Flags | Entropy | Notes |
|---|---:|---|---:|---|
| `.interp` | 28 | A | 3.941 |  |
| `.note.gnu.property` | 48 | A | 1.935 |  |
| `.note.gnu.build-id` | 36 | A | 4.192 |  |
| `.note.ABI-tag` | 32 | A | 1.561 |  |
| `.gnu.hash` | 76 | A | 4.850 |  |
| `.dynsym` | 2952 | A | 1.178 |  |
| `.dynstr` | 1446 | A | 4.707 |  |
| `.gnu.version` | 246 | A | 1.723 |  |
| `.gnu.version_r` | 192 | A | 3.205 |  |
| `.rela.dyn` | 5136 | A | 2.298 |  |
| `.rela.plt` | 2400 | A | 1.745 |  |
| `.init` | 27 | AX | 4.310 |  |
| `.plt` | 1616 | AX | 4.314 |  |
| `.plt.got` | 48 | AX | 3.677 |  |
| `.plt.sec` | 1600 | AX | 3.988 |  |
| `.text` | 74658 | AX | 6.272 |  |
| `.fini` | 13 | AX | 3.239 |  |
| `.rodata` | 19916 | A | 5.388 |  |
| `.eh_frame_hdr` | 1388 | A | 5.107 |  |
| `.eh_frame` | 8480 | A | 5.120 |  |
| `.init_array` | 8 | WA | 1.061 |  |
| `.fini_array` | 8 | WA | 1.061 |  |
| `.data.rel.ro` | 2680 | WA | 1.793 |  |
| `.dynamic` | 512 | WA | 1.589 |  |
| `.got` | 928 | WA | 1.657 |  |
| `.data` | 632 | WA | 1.231 |  |
| `.bss` | 4800 | WA | - |  |
| `.gnu_debugaltlink` | 73 | - | 5.090 |  |
| `.gnu_debuglink` | 52 | - | 4.258 |  |
| `.shstrtab` | 303 | - | 4.303 |  |

### Segments

| Type | Offset | File size | Flags | Notes |
|---|---|---:|---|---|
| PT_PHDR | `0x40` | 728 | R |  |
| PT_INTERP | `0x318` | 28 | R |  |
| PT_LOAD | `0x0` | 13400 | R |  |
| PT_LOAD | `0x4000` | 77969 | RX |  |
| PT_LOAD | `0x18000` | 29784 | R |  |
| PT_LOAD | `0x1ffd0` | 4776 | RW |  |
| PT_DYNAMIC | `0x20a58` | 512 | RW |  |
| PT_NOTE | `0x338` | 48 | R |  |
| PT_NOTE | `0x368` | 68 | R |  |
| PT_GNU_PROPERTY | `0x338` | 48 | R |  |
| PT_GNU_EH_FRAME | `0x1cdcc` | 1388 | R |  |
| PT_GNU_STACK | `0x0` | 0 | RW |  |
| PT_GNU_RELRO | `0x1ffd0` | 4144 | R |  |

## Capabilities by risk category

115 imports and 7 exports in total. Categories show what the sample is able to do, not what it does.

| Category | Functions |
|---|---|
| Anti-debug and timing | `clock_gettime` |
| Network | `gethostname` |

Libraries: `libselinux.so.1`, `libc.so.6`

## Indicators found in strings

**URLs** (4)

- `https://wiki.xiph.org/MIME_Types_and_File_Extensions`
- `https://www.gnu.org/software/coreutils/`
- `https://translationproject.org/team/`
- `https://gnu.org/licenses/gpl.html`

**Unix paths** (3)

- `/lib64/ld-linux-x86-64.so.2`
- `/usr/share/locale`
- `/usr/lib/debug/.dwz/x86_64-linux-gnu/coreutils.debug`

## Strings

815 strings of at least 6 characters (ASCII and UTF-16LE). First 30:

```text
0x000318 ascii   /lib64/ld-linux-x86-64.so.2
0x000f89 ascii   __cxa_finalize
0x000f98 ascii   __libc_start_main
0x000faa ascii   __cxa_atexit
0x000fb7 ascii   obstack_alloc_failed_handler
0x000fd4 ascii   stdout
0x000fdb ascii   __overflow
0x000fe6 ascii   fputs_unlocked
0x000ff5 ascii   __printf_chk
0x001008 ascii   malloc
0x001015 ascii   __stack_chk_fail
0x001026 ascii   nl_langinfo
0x001032 ascii   strchr
0x001039 ascii   __ctype_b_loc
0x001047 ascii   strlen
0x00104e ascii   __ctype_get_mb_cur_max
0x001065 ascii   mempcpy
0x00106d ascii   mbstowcs
0x001076 ascii   __mbstowcs_chk
0x001085 ascii   iswprint
0x00108e ascii   wcswidth
0x001097 ascii   wcstombs
0x0010a0 ascii   wcwidth
0x0010a8 ascii   __snprintf_chk
0x0010b7 ascii   snprintf
0x0010c0 ascii   sigismember
0x0010cc ascii   signal
0x0010d3 ascii   sigemptyset
0x0010df ascii   sigaction
0x0010e9 ascii   sigaddset
```

## Overlay and trailing data

No data after the end of the image.

## Method and limits

- The file is read as bytes. Headers, tables and strings are parsed with the Python standard library.
- Nothing is executed, loaded, emulated or disassembled.
- Entropy near 8.0 suggests compression or encryption; it can also be legitimate embedded data.
- Import categories show capability. Many benign programs import the same functions.
- A packed file hides most of its imports and strings, so a clean-looking report on a packed sample is not reassuring.
- This is triage. Confirming behaviour needs a proper analysis environment and an authorised scope.

_Generated by binary-triage 0.1.0._
