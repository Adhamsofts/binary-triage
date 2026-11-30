"""Format-independent analysis: entropy, strings, indicators, signatures, import risk."""
import ipaddress
import math
import re
from collections import Counter


def entropy(data):
    """Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in Counter(data).values()), 3)


# ---------------------------------------------------------------- strings

def extract_strings(data, min_len=6, limit=50000):
    """ASCII and UTF-16LE printable runs. Returns (items, truncated)."""
    min_len = max(2, int(min_len))
    found = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        found.append((m.start(), "ascii", m.group().decode("ascii")))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        found.append((m.start(), "utf16le", m.group().decode("utf-16-le")))
    found.sort(key=lambda t: t[0])
    truncated = len(found) > limit
    items = [{"offset": o, "encoding": e, "value": v} for o, e, v in found[:limit]]
    return items, truncated


_HIVE = r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)"
INDICATOR_PATTERNS = {
    "urls": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\^`|]{3,}", re.I),
    "ip_addresses": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
    "emails": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
    "windows_paths": re.compile(r"\b[A-Za-z]:\\(?:[\w .$()-]+\\?)+"),
    "unix_paths": re.compile(
        r"(?<![\w.])/(?:etc|usr|bin|sbin|tmp|var|dev|proc|home|root|sys|lib|lib64|opt|mnt|run)(?:/[\w.@+-]+)+"
    ),
    "registry_keys": re.compile(
        r"\b(?:" + _HIVE + r"|(?:SOFTWARE|SYSTEM)(?=\\(?:Microsoft|CurrentControlSet|Classes|Policies)))"
        r"\\[\w\\ .{}()$-]+",
        re.I,
    ),
}
AUTOSTART_RE = re.compile(r"\\(?:CurrentVersion\\Run(?:Once)?|Winlogon|Image File Execution Options)\b", re.I)


def find_indicators(strings, per_kind_limit=50):
    """Scan extracted strings for URLs, IPs, emails, paths and registry keys."""
    out = {k: [] for k in INDICATOR_PATTERNS}
    seen = {k: set() for k in INDICATOR_PATTERNS}
    for s in strings:
        text = s["value"]
        for kind, rx in INDICATOR_PATTERNS.items():
            for m in rx.finditer(text):
                val = m.group().rstrip(".,;:)")
                if kind == "ip_addresses":
                    try:
                        ip = ipaddress.ip_address(val)
                    except ValueError:
                        continue
                    if val.startswith("0."):
                        continue  # version numbers like 0.9.8.1
                    del ip
                if val in seen[kind] or len(out[kind]) >= per_kind_limit:
                    continue
                seen[kind].add(val)
                out[kind].append(val)
    return out


# ------------------------------------------------------------- signatures

SIGNATURES = [
    ("UPX", "packer", rb"UPX!|UPX0|UPX1|This file is packed with the UPX"),
    ("ASPack", "packer", rb"ASPack|\.aspack|\.adata"),
    ("Themida / WinLicense", "packer", rb"\.themida|Themida|WinLicense"),
    ("VMProtect", "packer", rb"\.vmp0|\.vmp1|VMProtect"),
    ("MPRESS", "packer", rb"\.MPRESS[12]\x00"),
    ("PECompact", "packer", rb"PECompact|PEC2TO"),
    ("Petite", "packer", rb"\.petite"),
    ("Enigma Protector", "packer", rb"\.enigma1|\.enigma2"),
    ("Armadillo", "packer", rb"Armadillo"),
    ("GCC", "compiler", rb"GCC: \("),
    ("Clang / LLVM", "compiler", rb"clang version|Apple clang"),
    ("Rust (rustc)", "compiler", rb"/rustc/[0-9a-f]{8,}|rustc version"),
    ("Go", "compiler", rb"Go build ID:|\xff Go buildinf:"),
    ("MinGW-w64", "compiler", rb"mingw-w64|Mingw-w64 runtime|__mingw_"),
    ("MSVC runtime", "compiler", rb"VCRUNTIME\d+|MSVCP\d+|vcruntime"),
    (".NET (CLR)", "runtime", rb"mscoree\.dll|_CorExeMain|_CorDllMain"),
    ("PyInstaller", "bundler", rb"PyInstaller|pyi-runtime-tmpdir|_MEIPASS"),
    ("Nuitka", "bundler", rb"Nuitka"),
]
_SIG_RX = [(n, k, re.compile(p)) for n, k, p in SIGNATURES]  # case-sensitive on purpose


def find_signatures(data):
    hits = {}
    for name, kind, rx in _SIG_RX:
        m = rx.search(data)
        if m and name not in hits:
            hits[name] = {"name": name, "kind": kind, "offset": m.start()}
    return sorted(hits.values(), key=lambda h: (h["kind"], h["name"]))


# ------------------------------------------------------------ import risk

CATEGORY_TITLES = {
    "process_memory": "Process and memory manipulation",
    "network": "Network",
    "crypto": "Crypto",
    "registry": "Registry",
    "anti_debug": "Anti-debug and timing",
}

_API = {
    "process_memory": """
        virtualalloc virtualallocex virtualprotect virtualprotectex virtualfree writeprocessmemory
        readprocessmemory createremotethread createremotethreadex openprocess ntunmapviewofsection
        ntwritevirtualmemory ntallocatevirtualmemory ntprotectvirtualmemory queueuserapc setthreadcontext
        getthreadcontext resumethread suspendthread createprocess winexec shellexecute shellexecuteex
        createtoolhelp32snapshot process32first process32next module32first module32next loadlibrary
        loadlibraryex getprocaddress ntcreatethreadex rtlcreateuserthread mapviewoffile mapviewoffileex
        setwindowshookex createfilemapping ntqueuesystem terminateprocess createthread
        mprotect mmap execve execv execvp execvpe execl execlp execle fork vfork clone system popen posix_spawn
        posix_spawnp dlopen dlsym process_vm_writev process_vm_readv memfd_create prctl kill setuid setgid
        chmod fexecve
    """,
    "network": """
        socket connect bind listen accept send recv sendto recvfrom gethostbyname gethostbyaddr getaddrinfo
        wsastartup wsasocket wsaconnect wsasend wsarecv closesocket inet_addr inet_ntoa internetopen
        internetconnect internetopenurl internetreadfile internetwritefile httpopenrequest httpsendrequest
        urldownloadtofile urldownloadtocachefile winhttpopen winhttpconnect winhttpsendrequest
        winhttpreaddata dnsquery_a dnsquery curl_easy_init curl_easy_perform gethostname sendmsg recvmsg
        setsockopt getpeername
    """,
    "crypto": """
        cryptacquirecontext cryptencrypt cryptdecrypt cryptgenkey cryptcreatehash crypthashdata cryptderivekey
        cryptimportkey cryptexportkey cryptgenrandom bcryptencrypt bcryptdecrypt bcryptgeneratesymmetrickey
        bcryptgenrandom bcryptopenalgorithmprovider cryptprotectdata cryptunprotectdata rand_bytes
        evp_encryptinit_ex evp_decryptinit_ex evp_cipher_ctx_new evp_digestinit_ex evp_aes_256_cbc
        aes_encrypt aes_decrypt aes_set_encrypt_key aes_set_decrypt_key sha256_init sha1_init md5_init
        rsa_public_encrypt rsa_private_decrypt gcry_cipher_open crypto_secretbox getrandom
    """,
    "registry": """
        regopenkey regopenkeyex regcreatekey regcreatekeyex regsetvalue regsetvalueex regqueryvalue
        regqueryvalueex regdeletekey regdeletevalue regenumkey regenumkeyex regenumvalue regclosekey
        reggetvalue regsavekey regloadkey ntsetvaluekey ntopenkey ntcreatekey
    """,
    "anti_debug": """
        isdebuggerpresent checkremotedebuggerpresent ntqueryinformationprocess ntsetinformationthread
        zwsetinformationthread outputdebugstring debugbreak ptrace gettickcount gettickcount64
        queryperformancecounter queryperformancefrequency getsystemtimeasfiletime getlocaltime
        sleep sleepex nanosleep usleep clock_gettime gettimeofday ntdelayexecution timegettime
    """,
}
CATEGORY_APIS = {k: set(v.split()) for k, v in _API.items()}
CATEGORY_PREFIXES = {"crypto": ("evp_", "aes_", "sha256_", "sha1_", "md5_", "rsa_", "gcry_", "mbedtls_", "bcrypt")}
STRONG_ANTI_DEBUG = {
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
    "ntsetinformationthread", "zwsetinformationthread", "debugbreak", "ptrace",
}


def normalize_api(name):
    """Lower-case API name without version suffix and without A/W/Ex decoration."""
    n = name.split("@", 1)[0].lstrip("_").lower()
    return n


def _candidates(n):
    yield n
    if n.endswith(("exa", "exw")):
        yield n[:-3]
    if n.endswith("ex"):
        yield n[:-2]
    if n.endswith(("a", "w")):
        yield n[:-1]
        if n[:-1].endswith("ex"):
            yield n[:-3]


def classify_api(name):
    """Return the list of risk categories an imported function name belongs to."""
    n = normalize_api(name)
    cats = []
    for cat, apis in CATEGORY_APIS.items():
        if any(c in apis for c in _candidates(n)) or any(n.startswith(p) for p in CATEGORY_PREFIXES.get(cat, ())):
            cats.append(cat)
    return cats


def group_by_risk(names):
    """Group imported or exported names by risk category (sorted, de-duplicated)."""
    groups = {k: set() for k in CATEGORY_APIS}
    for name in names:
        for cat in classify_api(name):
            groups[cat].add(name)
    return {k: sorted(v) for k, v in groups.items() if v}
