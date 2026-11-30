# binary-triage

A **static** triage tool for ELF and PE binaries. Point it at a file and it tells you what the file looks like: its headers, sections and entropy, what it imports grouped by risk, which strings and indicators it carries, whether it looks packed, and a plain verdict with reasons. It never runs the sample.

Pure Python standard library. No dependencies. Python 3.9+.

> ## Read this first: static analysis only
> **binary-triage never executes, loads, emulates or disassembles the file you give it.** It reads the bytes and parses headers and tables with `struct`. Nothing in the sample can run because of this tool.
> **Only analyse binaries you own or have the right to analyse.** The CLI refuses to run unless you pass `--authorized` to confirm this. You are responsible for how you use it, and for handling real malware safely (keep it off your main machine and out of shared folders). The software is provided as is, without warranty (see LICENSE).
> The verdict is a heuristic triage. It is not a malware detector and not proof that a file is safe or malicious.

## Quick start

```bash
git clone https://github.com/Adhamsofts/binary-triage
cd binary-triage
python -m binary_triage /bin/ls --authorized --markdown report.md --json report.json
```

Or install the `binary-triage` command with `pip install .`.

No sample at hand? Generate inert synthetic ones (built with `struct.pack`, no real code):

```bash
python examples/make_samples.py samples/
python -m binary_triage samples/injector.exe --authorized
```

Options: `--json FILE`, `--markdown FILE`, `--min-string-length N` (default 6), `--max-strings N` (strings kept in JSON and Markdown, default 200), `--all-strings`, `--max-size BYTES`, `--quiet`, and `--fail-on {stripped,packed,suspicious}` (exit status 1 if the verdict is that severe or worse, useful in CI). Exit status 2 means the file could not be analysed.

## What it checks

| Area | Checks |
|---|---|
| Headers | Magic, class (32/64-bit), endianness, machine, file type, entry point (and the section it falls in), OS/ABI, PE subsystem and timestamp, linker version |
| Sections and segments | Name, size, flags, **Shannon entropy per section**, **writable + executable** sections and segments, executable stack, missing section header table |
| Imports and exports | ELF dynamic symbols, PE import and export tables (including ordinal imports). Grouped into: process and memory manipulation, network, crypto, registry, anti-debug and timing |
| Strings | ASCII and UTF-16LE with a minimum length. Indicators pulled out of them: URLs, IP addresses, email addresses, Windows and Unix paths, registry keys (autostart keys are called out) |
| Signatures | Packers and protectors (UPX, ASPack, Themida, VMProtect, MPRESS, PECompact, Petite, Enigma, Armadillo), compilers and runtimes (GCC, Clang, Rust, Go, MinGW, MSVC, .NET, PyInstaller, Nuitka), plus the ELF `.comment` section and PE Rich header |
| Overlay | Data after the end of the image: size, entropy, leading magic (embedded PE, ELF, ZIP...), and whether it is just an Authenticode signature |
| Verdict | `normal`, `stripped`, `packed` or `suspicious`, with every reason listed |

## How the verdict works

Each rule adds a reason. Some mark the file as packed, others add to a suspicion score (3 or more means suspicious).

- **packed**: a packer signature, an executable section with entropy of 7.2 or more, a PE entry point outside the sections or in a non-executable one, an executable section that is empty on disk but large in memory (the UPX layout), or an import table of only `LoadLibrary` and `GetProcAddress`.
- **suspicious**: writable and executable sections, remote-process injection API combinations, a downloader plus launcher pair, several anti-debug APIs, high-entropy trailing data or an embedded executable, autostart registry keys, and network + crypto + process manipulation together.
- **stripped**: an otherwise normal ELF without `.symtab`. Most release builds look like this.
- **normal**: none of the above.

A single import such as `mmap`, `socket` or `ptrace` does not make a file suspicious. Many ordinary programs use them. Categories show what a sample *can* do, not what it does.

## Output

- **Console report** for quick reading.
- **JSON** (`--json`) with every field, for automation and dashboards.
- **Markdown** (`--markdown`) client-ready report: summary and verdict, file facts and hashes, sections, capabilities by risk category, indicators, strings, overlay, and a method-and-limits section.

Real examples are in [`examples/output/`](examples/output): a run on a real system binary (`system-ls.*`), and two runs on synthetic samples (`synthetic-injector.*`, `synthetic-packed-upx-like.*`).

Example, the head of the report for `/bin/ls`:

```text
VERDICT  : STRIPPED
           ELF 64-bit x86-64 looks like a normal executable with symbols stripped.
  - No symbol table (.symtab): stripped, as most release builds are
  - No packer markers, no writable+executable sections, no high-entropy code, no suspicious API combinations
```

And for the synthetic injector sample:

```text
VERDICT  : SUSPICIOUS
  ! Writable and executable section(s): .text
  ! Imports allocate memory in another process, write to it and start execution there (classic injection pattern)
  ! Combines process/memory manipulation, network and crypto APIs
  ! Contains an autostart registry key (Run, Winlogon or IFEO path)
  ! 4096 bytes of high-entropy trailing data (entropy 7.95): possible embedded payload
```

## How "never executes" is enforced

It is a property of the code structure, not a promise:

1. `loader.py` is the only module that opens the sample, read-only and in binary mode. It refuses anything that is not a regular file (directories, devices, named pipes) and files above a size limit.
2. No module imports `subprocess`, `ctypes`, `socket`, `importlib`, `mmap`, `pickle` or similar, and no module calls `eval`, `exec`, `compile`, `os.system`, `os.exec*` or `os.popen`. A test parses every module with `ast` and fails if that ever changes.
3. The parsers only call `struct.unpack_from`, slice bytes and run regular expressions over them. Every offset is bounds checked, and a malformed file raises `ParseError` instead of crashing.
4. A behavioural test feeds the tool an executable shell script that would create a marker file if run, and asserts that the marker never appears. Another test checks that analysed files keep the same content and permissions.

## Architecture

```
binary_triage/
  loader.py    the single place a file is read (rb only)
  elf.py       ELF parser (32/64-bit, both endiannesses)
  pe.py        PE/COFF parser (PE32 and PE32+)
  core.py      entropy, strings, indicators, signatures, import risk tables
  verdict.py   heuristics: facts in, verdict and reasons out
  analyzer.py  orchestration and overlay detection
  report.py    console, JSON, Markdown
  cli.py       command line
tests/fixtures.py   builds synthetic ELF and PE files in memory
examples/make_samples.py   writes inert demo samples
```

## Tests

```bash
python -m unittest discover -v
```

70 tests cover the entropy and string helpers, every indicator type, ELF 32/64-bit little and big endian, PE32 and PE32+, ordinal imports, exports, overlays and signatures, truncated and corrupted files, every verdict path, the CLI, and the never-execute guarantees. Fixtures are generated programmatically with `struct.pack`, so the tests are hermetic and do not depend on the machine, on installed compilers or on real binaries.

## Limits

- It reads structure, not behaviour. Packed or encrypted samples hide most of their imports and strings, so a clean report on a packed file is not reassuring.
- Entropy near 8 means compressed or encrypted data. That is common in legitimate files too (archives, resources, embedded assets).
- Import categories come from API names. Statically linked, obfuscated or dynamically resolved code will not show up.
- String indicators are pattern matches. IP-like version numbers and sample text can produce false positives.
- ELF and PE only. Mach-O, scripts, .NET IL and Java bytecode are not parsed. There is no disassembly and no decompilation.
- Confirming what a sample actually does needs an authorised analysis environment and a person.

## License

MIT
