"""Turn the collected facts into a plain-language verdict with reasons."""
from .core import STRONG_ANTI_DEBUG, normalize_api

HIGH_ENTROPY = 7.2
MINIMAL_IMPORT_SET = {"loadlibrary", "getprocaddress", "exitprocess", "virtualalloc", "virtualprotect", "virtualfree",
                      "loadlibrarya", "loadlibraryw", "getmodulehandlea", "getmodulehandlew"}
SEVERITY_ORDER = {"normal": 0, "stripped": 1, "packed": 2, "suspicious": 3}


def _names(result):
    return {normalize_api(i["name"]) for i in result["imports"]}


def judge(result):
    """Return {label, score, summary, reasons[]}. Heuristics only, never proof."""
    reasons = []  # (level, text)
    score = 0
    packed = False

    def warn(text, pts=0):
        nonlocal score
        score += pts
        reasons.append({"level": "warn", "text": text})

    def info(text):
        reasons.append({"level": "info", "text": text})

    fmt = result["format"]
    names = _names(result)

    for sig in result["signatures"]:
        if sig["kind"] == "packer":
            packed = True
            warn("Packer or protector signature found: %s" % sig["name"])

    for s in result["sections"]:
        ent, size = s.get("entropy"), s.get("size") or 0
        if ent is None or size < 512:
            continue
        executable = "X" in s["flags"] or s.get("type") == "CODE"
        if executable and ent >= HIGH_ENTROPY:
            packed = True
            warn("Executable section %s has entropy %.2f (compressed or encrypted code)" % (s["name"], ent))
        elif ent >= 7.5 and size >= 4096 and s["name"] != ".rsrc":
            warn("Section %s has very high entropy %.2f (compressed or encrypted data)" % (s["name"], ent), 1)

    wx_secs = [s["name"] or "#%d" % s["index"] for s in result["sections"] if s["wx"]]
    if wx_secs:
        warn("Writable and executable section(s): %s" % ", ".join(wx_secs), 2)
    wx_segs = [g for g in result["segments"] if g["wx"]]
    if wx_segs and not wx_secs:
        warn("Writable and executable segment (%s)" % wx_segs[0]["type"], 2)
    if result.get("exec_stack"):
        warn("Executable stack requested (PT_GNU_STACK has X)", 1)

    if fmt == "ELF" and not result["has_section_headers"]:
        warn("No section header table; typical of packed or hand-crafted ELF files", 1)
    if fmt == "PE":
        es = result.get("entry_section")
        if es is None and result["header"]["entry_point"]:
            packed = True
            warn("Entry point lies outside every section")
        elif es:
            efl = result.get("entry_section_flags") or ""
            if "X" not in efl:
                packed = True
                warn("Entry point is in section %s, which is not executable" % es)
        for s in result["sections"]:
            if s["size"] == 0 and s["virtual_size"] >= 0x1000 and "X" in s["flags"]:
                packed = True
                warn("Section %s is executable, empty on disk and %d bytes in memory (unpacking stub layout)" % (s["name"], s["virtual_size"]))
        if result["header"]["type"] == "EXE" and 0 < len(names) <= 6 and names <= MINIMAL_IMPORT_SET:
            packed = True
            warn("Import table is minimal (%s); the real APIs are probably resolved at runtime" % ", ".join(sorted(names)))

    risk = result["risk"]
    if names & {"virtualallocex", "ntallocatevirtualmemory"} and names & {"writeprocessmemory", "ntwritevirtualmemory"} \
            and names & {"createremotethread", "createremotethreadex", "ntcreatethreadex", "queueuserapc", "setthreadcontext", "rtlcreateuserthread"}:
        warn("Imports allocate memory in another process, write to it and start execution there (classic injection pattern)", 3)
    elif "process_vm_writev" in names:
        warn("Imports process_vm_writev (writes into another process's memory)", 2)
    if names & {"urldownloadtofile", "urldownloadtocachefile"} and names & {"createprocess", "winexec", "shellexecute", "shellexecuteex"}:
        warn("Imports a download API together with a process launch API (downloader pattern)", 2)
    strong = sorted(n for n in names if n in STRONG_ANTI_DEBUG)
    if len(strong) >= 2:
        warn("Several anti-debugging APIs: %s" % ", ".join(strong), 1)
    elif strong and fmt == "ELF":
        info("Uses %s (debuggers use it too, but so does anti-debug code)" % strong[0])
    if {"process_memory", "network", "crypto"} <= set(risk):
        warn("Combines process/memory manipulation, network and crypto APIs", 1)
    if any("autostart" == k for k in result["indicators"].get("flags", [])):
        warn("Contains an autostart registry key (Run, Winlogon or IFEO path)", 1)

    ov = result["overlay"]
    if ov and ov["size"]:
        if ov.get("is_signature"):
            info("Overlay is the Authenticode signature (%d bytes)" % ov["size"])
        elif ov["size"] >= 1024 and ov["entropy"] >= 7.0:
            warn("%d bytes of high-entropy trailing data (entropy %.2f): possible embedded payload" % (ov["size"], ov["entropy"]), 2)
        elif ov.get("magic"):
            warn("%d bytes of trailing data starting with %s signature" % (ov["size"], ov["magic"]), 2)
        else:
            info("%d bytes of trailing data after the image (entropy %.2f)" % (ov["size"], ov["entropy"]))

    if fmt == "ELF" and result["stripped"]:
        info("No symbol table (.symtab): stripped, as most release builds are")
    for sig in result["signatures"]:
        if sig["kind"] != "packer":
            info("%s toolchain or runtime marker: %s" % (sig["kind"], sig["name"]))
    for w in result["warnings"]:
        warn("Parser note: " + w)

    if packed:
        label = "packed"
    elif score >= 3:
        label = "suspicious"
    elif fmt == "ELF" and result["stripped"]:
        label = "stripped"
    else:
        label = "normal"

    h = result["header"]
    what = "%s %s %s" % (h["format"], h["class"], h["machine"])
    if label == "packed":
        text = "%s looks packed or protected%s." % (what, ", and also shows suspicious capabilities" if score >= 3 else "")
    elif label == "suspicious":
        text = "%s has structure or capabilities that need a closer look." % what
    elif label == "stripped":
        text = "%s looks like a normal executable with symbols stripped." % what
    else:
        text = "%s looks like a normal executable." % what
    if not any(r["level"] == "warn" for r in reasons) and label in ("normal", "stripped"):
        info("No packer markers, no writable+executable sections, no high-entropy code, no suspicious API combinations")
    return {"label": label, "score": score, "summary": text, "reasons": reasons,
            "note": "Heuristic triage from static structure only. It is not a malware verdict."}
