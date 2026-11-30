"""Guarantees that the tool never executes a sample, enforced by structure and by behaviour."""
import ast
import contextlib
import io
import hashlib
import os
import pathlib
import stat
import tempfile
import unittest

from binary_triage.analyzer import analyze
from binary_triage.cli import main
from binary_triage.errors import ParseError
from binary_triage.loader import load_sample
from tests.fixtures import build_elf, build_pe

PKG = pathlib.Path(__file__).resolve().parent.parent / "binary_triage"
FORBIDDEN_IMPORTS = {"subprocess", "ctypes", "multiprocessing", "socket", "ssl", "urllib", "http", "ftplib",
                     "telnetlib", "smtplib", "importlib", "runpy", "pty", "mmap", "cffi", "requests", "pickle", "marshal"}
FORBIDDEN_BUILTINS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_ATTRS = {"system", "popen", "execv", "execve", "execl", "execlp", "execvp", "spawnl", "spawnv", "fork",
                   "startfile", "dlopen", "LoadLibrary", "load_module", "Popen", "run", "call", "check_output"}


class StructureTests(unittest.TestCase):
    def modules(self):
        files = sorted(PKG.glob("*.py"))
        self.assertGreaterEqual(len(files), 8)
        return files

    def test_no_execution_or_network_imports(self):
        for f in self.modules():
            tree = ast.parse(f.read_text())
            for node in ast.walk(tree):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    mods = [node.module]
                for m in mods:
                    self.assertNotIn(m.split(".")[0], FORBIDDEN_IMPORTS, "%s imports %s" % (f.name, m))

    def test_no_dynamic_execution_calls(self):
        for f in self.modules():
            for node in ast.walk(ast.parse(f.read_text())):
                if isinstance(node, ast.Call):
                    fn = node.func
                    if isinstance(fn, ast.Name):
                        self.assertNotIn(fn.id, FORBIDDEN_BUILTINS, "%s calls %s" % (f.name, fn.id))
                    elif isinstance(fn, ast.Attribute):
                        self.assertNotIn(fn.attr, FORBIDDEN_ATTRS, "%s calls .%s" % (f.name, fn.attr))

    def test_only_loader_reads_the_sample_and_only_in_binary_mode(self):
        opens = {}
        for f in self.modules():
            for node in ast.walk(ast.parse(f.read_text())):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open":
                    opens.setdefault(f.name, []).append(node)
        self.assertEqual(set(opens), {"loader.py", "cli.py"})
        for call in opens["loader.py"]:
            self.assertEqual(call.args[1].value, "rb")
        for call in opens["cli.py"]:  # report files only, always written as text, never the sample
            self.assertEqual(call.args[1].value, "w")


class BehaviourTests(unittest.TestCase):
    @staticmethod
    def digest(path):
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()

    def test_sample_is_not_modified_and_never_run(self):
        with tempfile.TemporaryDirectory() as d:
            canary = os.path.join(d, "canary")
            script = os.path.join(d, "bait.sh")
            with open(script, "w") as fh:
                fh.write("#!/bin/sh\ntouch %s\n" % canary)
            os.chmod(script, 0o755)
            before = self.digest(script)
            with contextlib.redirect_stderr(io.StringIO()):
                rc = main([script, "--authorized", "--quiet"])
            self.assertEqual(rc, 2)  # not an ELF or PE
            self.assertFalse(os.path.exists(canary), "sample was executed")
            self.assertEqual(self.digest(script), before)

    def test_analysis_leaves_file_and_mode_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            for name, data in (("a.elf", build_elf()), ("b.exe", build_pe())):
                p = os.path.join(d, name)
                with open(p, "wb") as fh:
                    fh.write(data)
                os.chmod(p, 0o755)
                st = os.stat(p)
                self.assertEqual(main([p, "--authorized", "--quiet"]), 0)
                st2 = os.stat(p)
                self.assertEqual((st.st_mode, st.st_size, st.st_mtime_ns), (st2.st_mode, st2.st_size, st2.st_mtime_ns))
                with open(p, "rb") as fh:
                    self.assertEqual(fh.read(), data)
                self.assertEqual(os.listdir(d).count(name), 1)

    def test_refuses_non_regular_files(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ParseError):
                load_sample(d)
            fifo = os.path.join(d, "pipe")
            os.mkfifo(fifo)
            self.assertTrue(stat.S_ISFIFO(os.stat(fifo).st_mode))
            with self.assertRaises(ParseError):
                load_sample(fifo)  # would block forever if it were opened
            with self.assertRaises(ParseError):
                load_sample(os.path.join(d, "missing"))

    def test_size_limit(self):
        with tempfile.NamedTemporaryFile() as fh:
            fh.write(build_elf())
            fh.flush()
            with self.assertRaises(ParseError):
                load_sample(fh.name, max_size=10)

    def test_non_binary_input_rejected(self):
        for blob in (b"", b"hello", b"MZ" + b"\0" * 200, b"\x7fELF"):
            with self.assertRaises(ParseError):
                analyze(blob)


if __name__ == "__main__":
    unittest.main()
