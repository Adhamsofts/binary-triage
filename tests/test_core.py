import unittest

from binary_triage import core
from tests.fixtures import random_bytes


class EntropyTests(unittest.TestCase):
    def test_empty_and_constant(self):
        self.assertEqual(core.entropy(b""), 0.0)
        self.assertEqual(core.entropy(b"A" * 1000), 0.0)

    def test_uniform_is_eight(self):
        self.assertEqual(core.entropy(bytes(range(256)) * 8), 8.0)

    def test_random_is_high_text_is_low(self):
        self.assertGreater(core.entropy(random_bytes(4096)), 7.9)
        self.assertLess(core.entropy(b"hello world, this is plain english text. " * 50), 5.0)


class StringTests(unittest.TestCase):
    def test_ascii_min_length(self):
        items, trunc = core.extract_strings(b"\0\0abc\0\0abcdefgh\0", 6)
        self.assertEqual([i["value"] for i in items], ["abcdefgh"])
        self.assertFalse(trunc)
        items, _ = core.extract_strings(b"\0\0abc\0\0abcdefgh\0", 3)
        self.assertEqual(len(items), 2)

    def test_utf16(self):
        items, _ = core.extract_strings(b"\xff" + "cmd.exe /c".encode("utf-16-le") + b"\xff", 5)
        self.assertEqual(items[0]["encoding"], "utf16le")
        self.assertEqual(items[0]["value"], "cmd.exe /c")

    def test_truncation_flag(self):
        data = b"\0".join(b"string%03d" % i for i in range(20))
        items, trunc = core.extract_strings(data, 6, limit=5)
        self.assertEqual(len(items), 5)
        self.assertTrue(trunc)


class IndicatorTests(unittest.TestCase):
    def find(self, *texts):
        return core.find_indicators([{"value": t} for t in texts])

    def test_all_kinds(self):
        ind = self.find(
            "GET http://evil.example.com/a.php?id=1 HTTP/1.1", "connect 203.0.113.7:4444", "admin@corp.example.org",
            r"C:\Users\Public\payload.exe", "/etc/passwd", r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater")
        self.assertIn("http://evil.example.com/a.php?id=1", ind["urls"])
        self.assertEqual(ind["ip_addresses"], ["203.0.113.7"])
        self.assertEqual(ind["emails"], ["admin@corp.example.org"])
        self.assertTrue(any(p.startswith(r"C:\Users\Public") for p in ind["windows_paths"]))
        self.assertEqual(ind["unix_paths"], ["/etc/passwd"])
        self.assertEqual(len(ind["registry_keys"]), 2)

    def test_invalid_ip_and_version_numbers_ignored(self):
        ind = self.find("999.1.1.1", "0.9.8.1", "version 1.2.3")
        self.assertEqual(ind["ip_addresses"], [])

    def test_deduplicates(self):
        ind = self.find("http://a.example/x", "http://a.example/x")
        self.assertEqual(len(ind["urls"]), 1)


class SignatureTests(unittest.TestCase):
    def test_upx_and_gcc(self):
        hits = {h["name"]: h for h in core.find_signatures(b"xx UPX! yy GCC: (Debian 12) zz")}
        self.assertEqual(hits["UPX"]["kind"], "packer")
        self.assertEqual(hits["GCC"]["kind"], "compiler")

    def test_no_false_positive_on_ordinary_words(self):
        self.assertEqual(core.find_signatures(b"deflate compress1 mpress1 decompress2 PE compact"), [])

    def test_clean_data(self):
        self.assertEqual(core.find_signatures(b"nothing to see here"), [])


class RiskTests(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(core.classify_api("CreateProcessA"), ["process_memory"])
        self.assertEqual(core.classify_api("RegSetValueExW"), ["registry"])
        self.assertEqual(core.classify_api("WSAStartup"), ["network"])
        self.assertEqual(core.classify_api("CryptEncrypt"), ["crypto"])
        self.assertEqual(core.classify_api("EVP_EncryptInit_ex"), ["crypto"])
        self.assertEqual(core.classify_api("IsDebuggerPresent"), ["anti_debug"])
        self.assertEqual(core.classify_api("ptrace"), ["anti_debug"])
        self.assertEqual(core.classify_api("memcpy"), [])
        self.assertEqual(core.classify_api("RegisterClassA"), [])

    def test_grouping(self):
        g = core.group_by_risk(["socket", "connect", "VirtualAllocEx", "strlen"])
        self.assertEqual(g["network"], ["connect", "socket"])
        self.assertEqual(g["process_memory"], ["VirtualAllocEx"])
        self.assertNotIn("crypto", g)


if __name__ == "__main__":
    unittest.main()
