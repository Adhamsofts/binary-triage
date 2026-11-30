import unittest

from binary_triage.errors import ParseError
from binary_triage.pe import is_pe, parse_pe
from tests.fixtures import build_pe, random_bytes


class PeHeaderTests(unittest.TestCase):
    def test_pe32_exe(self):
        r = parse_pe(build_pe(rich=True))
        h = r["header"]
        self.assertEqual((h["class"], h["machine"], h["type"]), ("PE32 (32-bit)", "x86", "EXE"))
        self.assertEqual(h["subsystem"], "Windows console")
        self.assertEqual(h["entry_point"], 0x1000)
        self.assertEqual(r["entry_section"], ".text")
        self.assertTrue(h["timestamp"].startswith("2023-11-14"))
        self.assertTrue(any("Rich" in x for x in r["compiler_hints"]))
        self.assertIn("Linker version 14.0", r["compiler_hints"])

    def test_pe32plus_dll(self):
        r = parse_pe(build_pe(pe64=True, dll=True, subsystem=2, exports=("Alpha", "Beta")))
        h = r["header"]
        self.assertEqual((h["class"], h["machine"], h["type"]), ("PE32+ (64-bit)", "x86-64", "DLL"))
        self.assertEqual(r["exports"], ["Alpha", "Beta"])

    def test_arm64_machine(self):
        self.assertEqual(parse_pe(build_pe(pe64=True, machine=0xAA64))["header"]["machine"], "AArch64")


class PeStructureTests(unittest.TestCase):
    def test_sections(self):
        r = parse_pe(build_pe(text=random_bytes(2048)))
        sec = {s["name"]: s for s in r["sections"]}
        self.assertEqual(set(sec), {".text", ".rdata", ".data"})
        self.assertEqual(sec[".text"]["flags"], "RX")
        self.assertGreater(sec[".text"]["entropy"], 7.5)
        self.assertEqual(sec[".data"]["flags"], "RW")
        self.assertFalse(any(s["wx"] for s in r["sections"]))

    def test_wx_section(self):
        r = parse_pe(build_pe(text_flags=0xE0000020))
        self.assertTrue(next(s for s in r["sections"] if s["name"] == ".text")["wx"])

    def test_imports_pe32_and_pe32plus(self):
        imp = {"KERNEL32.dll": ["CreateFileA", "VirtualAlloc"], "WS2_32.dll": ["connect", "#23"]}
        for pe64 in (False, True):
            r = parse_pe(build_pe(pe64=pe64, imports=imp))
            got = [(i["library"], i["name"]) for i in r["imports"]]
            self.assertEqual(got, [("KERNEL32.dll", "CreateFileA"), ("KERNEL32.dll", "VirtualAlloc"),
                                   ("WS2_32.dll", "connect"), ("WS2_32.dll", "ordinal#23")])
            self.assertEqual(r["needed_libraries"], ["KERNEL32.dll", "WS2_32.dll"])

    def test_no_imports(self):
        self.assertEqual(parse_pe(build_pe(imports={}))["imports"], [])

    def test_entry_outside_sections(self):
        self.assertIsNone(parse_pe(build_pe(entry_rva=0x90000))["entry_section"])

    def test_overlay_boundary(self):
        plain = build_pe()
        self.assertEqual(parse_pe(plain)["image_end"], len(plain))
        extra = build_pe(overlay=b"X" * 123)
        self.assertEqual(parse_pe(extra)["image_end"], len(extra) - 123)

    def test_certificate_directory(self):
        r = parse_pe(build_pe(signature=True))
        self.assertEqual(r["certificate"]["offset"], r["image_end"])


class PeRobustnessTests(unittest.TestCase):
    def test_is_pe(self):
        self.assertTrue(is_pe(build_pe()))
        self.assertFalse(is_pe(b"MZ" + b"\0" * 100))
        self.assertFalse(is_pe(b""))

    def test_truncated_files_never_crash(self):
        data = build_pe()
        for cut in (2, 0x40, 0x80, 0x90, 0xF0, 0x200, 0x3FF, 0x500, len(data) - 100):
            try:
                parse_pe(data[:cut])
            except ParseError:
                pass

    def test_bad_optional_magic(self):
        data = bytearray(build_pe())
        data[0x98:0x9A] = b"\x34\x12"
        with self.assertRaises(ParseError):
            parse_pe(bytes(data))


if __name__ == "__main__":
    unittest.main()
