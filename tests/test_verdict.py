import unittest

from binary_triage.analyzer import analyze
from tests.fixtures import build_elf, build_pe, random_bytes

INJECT = {"KERNEL32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                           "LoadLibraryA", "GetProcAddress", "ExitProcess", "CreateFileA", "ReadFile"]}


def texts(result):
    return " | ".join(r["text"] for r in result["verdict"]["reasons"])


class ElfVerdictTests(unittest.TestCase):
    def test_normal(self):
        r = analyze(build_elf(symtab=True))
        self.assertEqual(r["verdict"]["label"], "normal")

    def test_stripped(self):
        r = analyze(build_elf(symtab=False))
        self.assertEqual(r["verdict"]["label"], "stripped")
        self.assertIn("symbol table", texts(r))

    def test_upx_marker_is_packed(self):
        r = analyze(build_elf(strip_sections=True, trailing=b"$Info: This file is packed with the UPX executable packer $"))
        self.assertEqual(r["verdict"]["label"], "packed")
        self.assertIn("UPX", texts(r))

    def test_high_entropy_code_is_packed(self):
        r = analyze(build_elf(text=random_bytes(4096)))
        self.assertEqual(r["verdict"]["label"], "packed")
        self.assertIn("entropy", texts(r))

    def test_wx_and_rwx_segment_suspicious(self):
        r = analyze(build_elf(wx_section=True, rwx_segment=True, exec_stack=True))
        self.assertEqual(r["verdict"]["label"], "suspicious")
        self.assertIn("Writable and executable", texts(r))

    def test_trailing_payload_flagged(self):
        r = analyze(build_elf(trailing=random_bytes(4096)))
        self.assertGreater(r["overlay"]["size"], 4000)
        self.assertIn("possible embedded payload", texts(r))
        self.assertEqual(r["verdict"]["label"], "normal" if r["verdict"]["score"] < 3 else "suspicious")

    def test_trailing_embedded_pe(self):
        r = analyze(build_elf(trailing=build_pe()))
        self.assertEqual(r["overlay"]["magic"], "MZ/PE")
        self.assertIn("MZ/PE", texts(r))

    def test_benign_imports_stay_normal(self):
        r = analyze(build_elf(imports=("mmap", "mprotect", "socket", "clock_gettime", "getrandom")))
        self.assertIn(r["verdict"]["label"], ("normal",))
        self.assertEqual(set(r["risk"]), {"process_memory", "network", "crypto", "anti_debug"})


class PeVerdictTests(unittest.TestCase):
    def test_normal(self):
        r = analyze(build_pe(imports={"KERNEL32.dll": ["CreateFileA", "ReadFile", "WriteFile", "ExitProcess",
                                                       "GetStdHandle", "HeapAlloc", "GetLastError"]}))
        self.assertEqual(r["verdict"]["label"], "normal")

    def test_injection_pattern_is_suspicious(self):
        r = analyze(build_pe(imports=INJECT))
        self.assertEqual(r["verdict"]["label"], "suspicious")
        self.assertIn("injection", texts(r))
        self.assertIn("process_memory", r["risk"])

    def test_upx_layout_is_packed(self):
        r = analyze(build_pe(
            imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect", "ExitProcess"]},
            extra_sections=[("UPX0", b"", 0xE0000080, 0x10000), ("UPX1", random_bytes(2048), 0xE0000040, None)],
            entry_rva=0x4000 + 0x10000))
        self.assertEqual(r["verdict"]["label"], "packed")
        self.assertTrue(any(s["name"] == "UPX" for s in r["signatures"]))

    def test_minimal_imports_and_odd_entry(self):
        r = analyze(build_pe(imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]}, entry_rva=0x3000))
        self.assertEqual(r["verdict"]["label"], "packed")
        self.assertIn("minimal", texts(r))

    def test_signature_overlay_is_not_suspicious(self):
        r = analyze(build_pe(signature=True))
        self.assertTrue(r["overlay"]["is_signature"])
        self.assertEqual(r["verdict"]["label"], "normal")

    def test_strings_and_indicators(self):
        blob = b"http://c2.example.net/gate.php\x00\x00\x00" + "C:\\Temp\\drop.exe".encode("utf-16-le") + b"\0\0" + \
               b"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\x00198.51.100.9\x00"
        r = analyze(build_pe(strings=blob))
        ind = r["indicators"]
        self.assertIn("http://c2.example.net/gate.php", ind["urls"])
        self.assertIn("198.51.100.9", ind["ip_addresses"])
        self.assertTrue(ind["windows_paths"])
        self.assertTrue(ind["registry_keys"])
        self.assertIn("autostart", ind["flags"])
        self.assertIn("autostart registry key", texts(r))

    def test_min_string_length_changes_results(self):
        data = build_pe(strings=b"\0abcdefgh\0")
        self.assertGreater(analyze(data, min_string_length=4)["strings"]["total"],
                           analyze(data, min_string_length=9)["strings"]["total"] - 0)
        self.assertEqual(analyze(data, min_string_length=4)["strings"]["min_length"], 4)


if __name__ == "__main__":
    unittest.main()
