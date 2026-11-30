import unittest

from binary_triage.elf import parse_elf
from binary_triage.errors import ParseError
from tests.fixtures import build_elf, random_bytes


class ElfHeaderTests(unittest.TestCase):
    def test_elf64_le(self):
        r = parse_elf(build_elf())
        h = r["header"]
        self.assertEqual((h["class"], h["endianness"], h["machine"]), ("64-bit", "little", "x86-64"))
        self.assertIn("DYN", h["type"])
        self.assertEqual(h["entry_point"], 0x401000)

    def test_elf32_big_endian_arm(self):
        r = parse_elf(build_elf(bits=32, endian=">", machine=0x28, etype=2))
        h = r["header"]
        self.assertEqual((h["class"], h["endianness"], h["machine"]), ("32-bit", "big", "ARM"))
        self.assertIn("EXEC", h["type"])
        self.assertEqual(r["imports"][0]["name"], "puts")
        self.assertEqual(r["exports"], ["main"])

    def test_os_abi_and_compiler_hints(self):
        r = parse_elf(build_elf(osabi=3))
        self.assertEqual(r["header"]["os_abi"], "Linux")
        self.assertTrue(any("GCC: (Debian 12.2.0-14)" in h for h in r["compiler_hints"]))
        self.assertTrue(any("ld-linux" in h for h in r["compiler_hints"]))
        self.assertEqual(r["needed_libraries"], ["libc.so.6"])


class ElfStructureTests(unittest.TestCase):
    def test_sections_have_entropy_and_flags(self):
        r = parse_elf(build_elf(text=random_bytes(2048)))
        sec = {s["name"]: s for s in r["sections"]}
        self.assertEqual(sec[".text"]["flags"], "AX")
        self.assertGreater(sec[".text"]["entropy"], 7.5)
        self.assertLess(sec[".rodata"]["entropy"], 4.0)
        self.assertFalse(any(s["wx"] for s in r["sections"]))

    def test_writable_executable_section_flagged(self):
        r = parse_elf(build_elf(wx_section=True))
        self.assertEqual([s["name"] for s in r["sections"] if s["wx"]], [".text"])

    def test_rwx_segment_and_exec_stack(self):
        r = parse_elf(build_elf(rwx_segment=True, exec_stack=True))
        self.assertTrue(any(g["wx"] and g["type"] == "PT_LOAD" for g in r["segments"]))
        self.assertTrue(r["exec_stack"])
        clean = parse_elf(build_elf())
        self.assertFalse(clean["exec_stack"])
        self.assertFalse(any(g["wx"] for g in clean["segments"]))

    def test_stripped_detection(self):
        self.assertFalse(parse_elf(build_elf(symtab=True))["stripped"])
        self.assertTrue(parse_elf(build_elf(symtab=False))["stripped"])

    def test_missing_section_headers(self):
        r = parse_elf(build_elf(strip_sections=True))
        self.assertFalse(r["has_section_headers"])
        self.assertEqual(r["sections"], [])
        self.assertTrue(r["warnings"])

    def test_imports_exports(self):
        r = parse_elf(build_elf(imports=("socket", "connect"), exports=("run", "stop")))
        self.assertEqual([i["name"] for i in r["imports"]], ["socket", "connect"])
        self.assertEqual(r["exports"], ["run", "stop"])

    def test_image_end_and_trailing(self):
        plain = build_elf()
        self.assertEqual(parse_elf(plain)["image_end"], len(plain))
        extra = build_elf(trailing=b"TRAILER" * 10)
        self.assertEqual(parse_elf(extra)["image_end"], len(extra) - 70)


class ElfRobustnessTests(unittest.TestCase):
    def test_not_elf(self):
        with self.assertRaises(ParseError):
            parse_elf(b"MZ" + b"\0" * 100)

    def test_bad_class(self):
        data = bytearray(build_elf())
        data[4] = 9
        with self.assertRaises(ParseError):
            parse_elf(bytes(data))

    def test_truncated_files_never_crash(self):
        data = build_elf()
        for cut in (3, 10, 40, 63, 64, 100, 200, 400, len(data) - 30):
            try:
                parse_elf(data[:cut])
            except ParseError:
                pass  # a clean ParseError is acceptable, any other exception is not

    def test_garbage_after_magic(self):
        for seed in (b"a", b"b", b"c"):
            blob = b"\x7fELF\x02\x01\x01\0" + random_bytes(300, seed)
            try:
                parse_elf(blob)
            except ParseError:
                pass


if __name__ == "__main__":
    unittest.main()
