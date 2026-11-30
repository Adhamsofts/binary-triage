import os
import tempfile
import unittest

from tests.fixtures import build_elf
from tests.test_cli import run


class OutputFileErrorTests(unittest.TestCase):
    """An unwritable --json or --markdown path must be a clean error, not a traceback.

    Exit status 2 means "could not do the job"; 1 is reserved for --fail-on.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.sample = os.path.join(self.tmp.name, "sample.elf")
        with open(self.sample, "wb") as fh:
            fh.write(build_elf())
        self.missing_dir = os.path.join(self.tmp.name, "no", "such", "dir")

    def check(self, flag):
        target = os.path.join(self.missing_dir, "out.txt")
        rc, _, err = run([self.sample, "--authorized", "--quiet", flag, target])
        self.assertEqual(rc, 2)
        self.assertIn("cannot write", err)
        self.assertIn(target, err)
        self.assertNotIn("Traceback", err)

    def test_unwritable_json_path(self):
        self.check("--json")

    def test_unwritable_markdown_path(self):
        self.check("--markdown")

    def test_output_path_that_is_a_directory(self):
        rc, _, err = run([self.sample, "--authorized", "--quiet", "--json", self.tmp.name])
        self.assertEqual(rc, 2)
        self.assertIn("cannot write", err)


if __name__ == "__main__":
    unittest.main()
