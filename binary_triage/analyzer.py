"""Orchestration: bytes in, one result dictionary out. Nothing here executes the sample."""
import os

from . import __version__
from .core import (AUTOSTART_RE, entropy, extract_strings, find_indicators, find_signatures,
                   group_by_risk)
from .elf import is_elf, parse_elf
from .errors import ParseError
from .loader import digests
from .pe import is_pe, parse_pe
from .verdict import judge

MAGICS = [(b"MZ", "MZ/PE"), (b"\x7fELF", "ELF"), (b"PK\x03\x04", "ZIP/JAR/APK"), (b"\x1f\x8b", "gzip"),
          (b"Rar!", "RAR"), (b"7z\xbc\xaf", "7-Zip"), (b"%PDF", "PDF")]


def _overlay(data, parsed):
    end = parsed["image_end"]
    if end <= 0 or end >= len(data):
        return None
    blob = data[end:]
    cert = parsed.get("certificate")
    is_sig = False
    if cert and cert["offset"] and cert["offset"] <= end + 8 and cert["offset"] + cert["size"] >= len(data) - 8:
        is_sig = True
    magic = next((n for m, n in MAGICS if blob.startswith(m)), None)
    return {"offset": end, "size": len(blob), "entropy": entropy(blob[:1 << 20]),
            "magic": None if is_sig else magic, "is_signature": is_sig,
            "preview_hex": blob[:16].hex()}


def analyze(data, path="<memory>", min_string_length=6, max_strings=100):
    if is_elf(data):
        parsed = parse_elf(data)
    elif is_pe(data):
        parsed = parse_pe(data)
    else:
        raise ParseError("unsupported file: not an ELF or PE image (no valid magic number)")

    imports = parsed["imports"]
    risk_imports = group_by_risk([i["name"] for i in imports])
    risk_exports = group_by_risk(parsed["exports"])
    risk = {k: sorted(set(risk_imports.get(k, [])) | set(risk_exports.get(k, [])))
            for k in set(risk_imports) | set(risk_exports)}

    strings, truncated = extract_strings(data, min_string_length)
    indicators = find_indicators(strings)
    flags = ["autostart"] if any(AUTOSTART_RE.search(k) for k in indicators["registry_keys"]) else []

    result = {
        "tool": {"name": "binary-triage", "version": __version__},
        "file": {"path": path, "name": os.path.basename(path), "size": len(data), **digests(data)},
        "format": parsed["header"]["format"],
        "header": parsed["header"],
        "sections": parsed["sections"],
        "segments": parsed["segments"],
        "imports": imports,
        "exports": parsed["exports"],
        "needed_libraries": parsed["needed_libraries"],
        "risk": risk,
        "compiler_hints": parsed["compiler_hints"],
        "signatures": find_signatures(data),
        "strings": {"min_length": min_string_length, "total": len(strings), "truncated": truncated,
                    "shown": strings[:max_strings]},
        "indicators": {**indicators, "flags": flags},
        "overlay": _overlay(data, parsed),
        "stripped": parsed["stripped"],
        "has_section_headers": parsed["has_section_headers"],
        "exec_stack": parsed["exec_stack"],
        "entry_section": parsed.get("entry_section"),
        "entry_section_flags": parsed.get("entry_section_flags"),
        "warnings": parsed["warnings"],
    }
    result["verdict"] = judge(result)
    return result
