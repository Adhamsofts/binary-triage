import contextlib
import io
import json
import os
import tempfile
import unittest

from binary_triage.cli import main
from tests.fixtures import build_elf, build_pe


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.elf = self.write("sample.elf", build_elf(symtab=False))
        self.pe = self.write("sample.exe", build_pe(signature=True))

    def write(self, name, data):
        p = os.path.join(self.tmp.name, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def test_requires_authorized(self):
        rc, out, err = run([self.elf])
        self.assertEqual(rc, 2)
        self.assertIn("--authorized", err)
        self.assertEqual(out, "")

    def test_console_report(self):
        rc, out, _ = run([self.elf, "--authorized"])
        self.assertEqual(rc, 0)
        for token in ("VERDICT", "STRIPPED", "SECTIONS", "IMPORTS", "CAPABILITIES", "STRINGS", "never executed"):
            self.assertIn(token, out)

    def test_json_and_markdown_files(self):
        j, m = os.path.join(self.tmp.name, "r.json"), os.path.join(self.tmp.name, "r.md")
        rc, _, _ = run([self.pe, "--authorized", "--quiet", "--json", j, "--markdown", m])
        self.assertEqual(rc, 0)
        with open(j) as fh:
            data = json.load(fh)
        self.assertEqual(data["format"], "PE")
        self.assertEqual(data["verdict"]["label"], "normal")
        self.assertEqual(len(data["file"]["sha256"]), 64)
        with open(m) as fh:
            md = fh.read()
        for token in ("# Binary triage report", "Static analysis only", "## Sections", "## Capabilities by risk category",
                      "## Overlay and trailing data", "## Method and limits", "right to analyse"):
            self.assertIn(token, md)

    def test_max_strings_limits_output(self):
        j = os.path.join(self.tmp.name, "r.json")
        run([self.elf, "--authorized", "--quiet", "--json", j, "--max-strings", "3"])
        with open(j) as fh:
            data = json.load(fh)
        self.assertEqual(len(data["strings"]["shown"]), 3)
        self.assertGreater(data["strings"]["total"], 3)

    def test_fail_on(self):
        packed = self.write("packed.elf", build_elf(strip_sections=True, trailing=b"UPX! UPX0"))
        self.assertEqual(run([packed, "--authorized", "--quiet", "--fail-on", "packed"])[0], 1)
        self.assertEqual(run([self.elf, "--authorized", "--quiet", "--fail-on", "packed"])[0], 0)
        self.assertEqual(run([self.elf, "--authorized", "--quiet", "--fail-on", "stripped"])[0], 1)

    def test_unsupported_and_missing_files(self):
        txt = self.write("note.txt", b"just text")
        rc, _, err = run([txt, "--authorized"])
        self.assertEqual(rc, 2)
        self.assertIn("unsupported", err)
        self.assertEqual(run([os.path.join(self.tmp.name, "nope"), "--authorized"])[0], 2)


if __name__ == "__main__":
    unittest.main()
