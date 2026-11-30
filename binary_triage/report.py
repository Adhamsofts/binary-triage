"""Console, JSON and Markdown renderers. Pure functions over the result dict."""
import json

from .core import CATEGORY_TITLES

DISCLAIMER = ("Static analysis only. The sample was read as bytes and never executed, loaded or disassembled. "
              "Findings are heuristics, not proof of malicious or benign behaviour.")


def _hex(n):
    return "0x%x" % n


def to_json(result):
    return json.dumps(result, indent=2, sort_keys=False, ensure_ascii=False)


def _wrap(items, limit):
    shown = items[:limit]
    more = len(items) - len(shown)
    return shown, more


def to_console(result, all_strings=False, string_limit=20):
    r, h, v = result, result["header"], result["verdict"]
    f = r["file"]
    out = []
    add = out.append
    add("binary-triage %s  (static analysis only, sample never executed)" % r["tool"]["version"])
    add("=" * 72)
    add("File     : %s" % f["path"])
    add("Size     : %d bytes" % f["size"])
    add("SHA-256  : %s" % f["sha256"])
    add("MD5      : %s" % f["md5"])
    add("")
    add("VERDICT  : %s" % v["label"].upper())
    add("           %s" % v["summary"])
    for x in v["reasons"]:
        add("  %s %s" % ("!" if x["level"] == "warn" else "-", x["text"]))
    add("")
    add("HEADER")
    add("  Format      : %s, %s, %s endian" % (h["format"], h["class"], h["endianness"]))
    add("  Machine     : %s" % h["machine"])
    add("  Type        : %s" % h["type"])
    add("  OS / ABI    : %s" % h["os_abi"])
    if h.get("subsystem"):
        add("  Subsystem   : %s" % h["subsystem"])
    add("  Entry point : %s%s" % (_hex(h["entry_point"]), " (in %s)" % r["entry_section"] if r.get("entry_section") else ""))
    if h.get("timestamp"):
        add("  Timestamp   : %s (can be forged)" % h["timestamp"])
    for hint in r["compiler_hints"]:
        add("  Hint        : %s" % hint)
    for s in r["signatures"]:
        add("  Signature   : %s (%s)" % (s["name"], s["kind"]))
    add("")
    add("SECTIONS (%d)" % len(r["sections"]))
    add("  %-18s %10s %-6s %8s  %s" % ("name", "size", "flags", "entropy", "notes"))
    for s in r["sections"]:
        if s["type"] == "NULL":
            continue
        ent = "%.3f" % s["entropy"] if s["entropy"] is not None else "-"
        notes = []
        if s["wx"]:
            notes.append("WRITABLE+EXECUTABLE")
        if s["entropy"] is not None and s["entropy"] >= 7.2 and s["size"] >= 512:
            notes.append("high entropy")
        add("  %-18s %10d %-6s %8s  %s" % (s["name"] or "-", s["size"], s["flags"] or "-", ent, ", ".join(notes)))
    if r["segments"]:
        add("")
        add("SEGMENTS (%d)" % len(r["segments"]))
        for g in r["segments"]:
            add("  %-18s offset=%-8s filesz=%-8d flags=%-4s%s" % (
                g["type"], _hex(g["offset"]), g["file_size"], g["flags"] or "-", "  WRITABLE+EXECUTABLE" if g["wx"] else ""))
    add("")
    add("IMPORTS: %d   EXPORTS: %d" % (len(r["imports"]), len(r["exports"])))
    if r["needed_libraries"]:
        libs, more = _wrap(r["needed_libraries"], 12)
        add("  Libraries: %s%s" % (", ".join(libs), " (+%d more)" % more if more else ""))
    add("")
    add("CAPABILITIES BY RISK CATEGORY")
    if r["risk"]:
        for cat, names in r["risk"].items():
            shown, more = _wrap(names, 12)
            add("  %-34s %s%s" % (CATEGORY_TITLES.get(cat, cat) + " (%d)" % len(names), ", ".join(shown),
                                   " (+%d more)" % more if more else ""))
    else:
        add("  none of the listed API categories are imported")
    add("")
    add("INDICATORS FOUND IN STRINGS")
    labels = [("urls", "URLs"), ("ip_addresses", "IP addresses"), ("emails", "Emails"),
              ("windows_paths", "Windows paths"), ("unix_paths", "Unix paths"), ("registry_keys", "Registry keys")]
    any_ind = False
    for key, label in labels:
        vals = r["indicators"][key]
        if vals:
            any_ind = True
            shown, more = _wrap(vals, 5)
            add("  %-14s %s%s" % (label, "; ".join(shown), " (+%d more)" % more if more else ""))
    if not any_ind:
        add("  none")
    add("")
    st = r["strings"]
    add("STRINGS: %d found (min length %d)%s" % (st["total"], st["min_length"], ", extraction capped" if st["truncated"] else ""))
    for s in (st["shown"] if all_strings else st["shown"][:string_limit]):
        add("  0x%06x %-7s %s" % (s["offset"], s["encoding"], s["value"][:100]))
    add("")
    ov = r["overlay"]
    if ov:
        add("OVERLAY / TRAILING DATA: %d bytes at offset %s, entropy %.2f%s" % (
            ov["size"], _hex(ov["offset"]), ov["entropy"], ", signature" if ov["is_signature"] else ""))
    else:
        add("OVERLAY / TRAILING DATA: none")
    add("")
    add(DISCLAIMER)
    return "\n".join(out) + "\n"


def _cell(x):
    return str(x).replace("|", "\\|").replace("\n", " ")


def to_markdown(result):
    r, h, v, f = result, result["header"], result["verdict"], result["file"]
    L = []
    a = L.append
    a("# Binary triage report: %s" % f["name"])
    a("")
    a("> **Static analysis only.** %s" % DISCLAIMER.split(". ", 1)[1].replace("Findings", "Findings"))
    a("> The sample was never executed. Analyse only files you have the right to analyse.")
    a("")
    a("## Summary")
    a("")
    a("**Verdict: %s.** %s" % (v["label"].upper(), v["summary"]))
    a("")
    for x in v["reasons"]:
        a("- %s%s" % ("**Warning:** " if x["level"] == "warn" else "", x["text"]))
    a("")
    a("_%s_" % v["note"])
    a("")
    a("## File")
    a("")
    a("| Field | Value |\n|---|---|")
    a("| Name | `%s` |" % f["name"])
    a("| Size | %d bytes |" % f["size"])
    a("| SHA-256 | `%s` |" % f["sha256"])
    a("| MD5 | `%s` |" % f["md5"])
    a("| Format | %s, %s, %s endian |" % (h["format"], h["class"], h["endianness"]))
    a("| Machine | %s |" % h["machine"])
    a("| Type | %s |" % h["type"])
    a("| OS / ABI | %s |" % h["os_abi"])
    if h.get("subsystem"):
        a("| Subsystem | %s |" % h["subsystem"])
    a("| Entry point | `%s`%s |" % (_hex(h["entry_point"]), " in `%s`" % r["entry_section"] if r.get("entry_section") else ""))
    if h.get("timestamp"):
        a("| Compile timestamp | %s (can be forged) |" % h["timestamp"])
    a("")
    if r["compiler_hints"] or r["signatures"]:
        a("### Compiler, packer and runtime hints")
        a("")
        for hint in r["compiler_hints"]:
            a("- %s" % hint)
        for s in r["signatures"]:
            a("- %s (%s)" % (s["name"], s["kind"]))
        a("")
    a("## Sections")
    a("")
    a("| Name | Size | Flags | Entropy | Notes |\n|---|---:|---|---:|---|")
    for s in r["sections"]:
        if s["type"] == "NULL":
            continue
        notes = []
        if s["wx"]:
            notes.append("writable + executable")
        if s["entropy"] is not None and s["entropy"] >= 7.2 and s["size"] >= 512:
            notes.append("high entropy")
        a("| `%s` | %d | %s | %s | %s |" % (_cell(s["name"] or "-"), s["size"], s["flags"] or "-",
                                            "%.3f" % s["entropy"] if s["entropy"] is not None else "-", ", ".join(notes)))
    a("")
    if r["segments"]:
        a("### Segments")
        a("")
        a("| Type | Offset | File size | Flags | Notes |\n|---|---|---:|---|---|")
        for g in r["segments"]:
            a("| %s | `%s` | %d | %s | %s |" % (g["type"], _hex(g["offset"]), g["file_size"], g["flags"] or "-",
                                               "writable + executable" if g["wx"] else ""))
        a("")
    a("## Capabilities by risk category")
    a("")
    a("%d imports and %d exports in total. Categories show what the sample is able to do, not what it does." % (
        len(r["imports"]), len(r["exports"])))
    a("")
    if r["risk"]:
        a("| Category | Functions |\n|---|---|")
        for cat, names in r["risk"].items():
            shown, more = _wrap(names, 25)
            a("| %s | %s |" % (CATEGORY_TITLES.get(cat, cat), _cell(", ".join("`%s`" % n for n in shown) + (" (+%d more)" % more if more else ""))))
    else:
        a("None of the tracked API categories are imported.")
    a("")
    if r["needed_libraries"]:
        a("Libraries: %s" % ", ".join("`%s`" % x for x in r["needed_libraries"][:30]))
        a("")
    a("## Indicators found in strings")
    a("")
    labels = [("urls", "URLs"), ("ip_addresses", "IP addresses"), ("emails", "Email addresses"),
              ("windows_paths", "Windows paths"), ("unix_paths", "Unix paths"), ("registry_keys", "Registry keys")]
    any_ind = False
    for key, label in labels:
        vals = r["indicators"][key]
        if vals:
            any_ind = True
            a("**%s** (%d)" % (label, len(vals)))
            a("")
            for x in vals[:20]:
                a("- `%s`" % x.replace("`", "'"))
            a("")
    if not any_ind:
        a("No URLs, IP addresses, emails, paths or registry keys were found.")
        a("")
    st = r["strings"]
    a("## Strings")
    a("")
    a("%d strings of at least %d characters (ASCII and UTF-16LE). First %d:" % (st["total"], st["min_length"], min(len(st["shown"]), 30)))
    a("")
    a("```text")
    for s in st["shown"][:30]:
        a("0x%06x %-7s %s" % (s["offset"], s["encoding"], s["value"][:120]))
    a("```")
    a("")
    a("## Overlay and trailing data")
    a("")
    ov = r["overlay"]
    if ov:
        a("%d bytes at offset `%s` after the last section, entropy %.2f%s." % (
            ov["size"], _hex(ov["offset"]), ov["entropy"], ", identified as a code signature" if ov["is_signature"] else ""))
    else:
        a("No data after the end of the image.")
    a("")
    a("## Method and limits")
    a("")
    a("- The file is read as bytes. Headers, tables and strings are parsed with the Python standard library.")
    a("- Nothing is executed, loaded, emulated or disassembled.")
    a("- Entropy near 8.0 suggests compression or encryption; it can also be legitimate embedded data.")
    a("- Import categories show capability. Many benign programs import the same functions.")
    a("- A packed file hides most of its imports and strings, so a clean-looking report on a packed sample is not reassuring.")
    a("- This is triage. Confirming behaviour needs a proper analysis environment and an authorised scope.")
    a("")
    a("_Generated by binary-triage %s._" % r["tool"]["version"])
    return "\n".join(L) + "\n"
