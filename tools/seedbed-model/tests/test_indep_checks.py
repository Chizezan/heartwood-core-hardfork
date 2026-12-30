"""The verdicts of the independent readings' checkers (`indep/check_a.py`, `indep/check_b.py`): a run in which a record was
skipped, or in which nothing was compared, fails as a run with a difference does. Each case runs a copy of the checker beside
a reading that is broken on purpose, over the stored vectors."""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

MODEL = pathlib.Path(__file__).resolve().parents[1]
STORED = pathlib.Path(os.environ.get("AC_VECTORS_DIR") or MODEL.parents[1] / "vectors" / "ac")


class IndependentCheckers(unittest.TestCase):
    def run_checker(self, letter, added="", vectors=STORED):
        """(exit code, output) of check_<letter>.py with `added` at the end of impl_<letter>.py."""
        with tempfile.TemporaryDirectory() as tmp:
            indep = pathlib.Path(tmp) / "tools" / "seedbed-model" / "indep"
            indep.mkdir(parents=True)
            shutil.copy(MODEL / "indep" / f"check_{letter}.py", indep)
            reading = (MODEL / "indep" / f"impl_{letter}.py").read_text(encoding="utf-8")
            (indep / f"impl_{letter}.py").write_text(reading + added, encoding="utf-8")
            run = subprocess.run([sys.executable, "-B", str(indep / f"check_{letter}.py")], text=True, check=False,
                                 env=dict(os.environ, AC_VECTORS_DIR=str(vectors)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return run.returncode, run.stdout

    def test_the_readings_as_they_are_pass(self):
        for letter in "ab":
            with self.subTest(letter):
                code, out = self.run_checker(letter)
                self.assertEqual(code, 0, out[-2000:])

    def test_a_setup_that_cannot_be_built_fails_the_check_of_reading_b(self):
        code, out = self.run_checker("b", "\n\ndef setup(record):\n    raise KeyError('broken')\n")
        self.assertRegex(out, r"(?m)^apply: agree=0 differ=0 skipped=[1-9]")
        self.assertEqual(code, 1)

    def test_one_skipped_record_fails_the_check_of_reading_b(self):
        added = ("\n\n_setup, _left = setup, [1]\n\n\ndef setup(record):\n    if _left:\n        _left.pop()\n"
                 "        raise ValueError('broken')\n    return _setup(record)\n")
        code, out = self.run_checker("b", added)
        self.assertRegex(out, r"(?m)^setup: agree=[1-9][0-9]* differ=0 skipped=1$")
        self.assertEqual(code, 1)

    def test_a_skipped_operation_fails_the_check_of_reading_a(self):
        added = ("\n\n_compute = compute\n\n\ndef compute(op, value):\n    if op == 'tx.decode':\n"
                 "        raise Unsupported('broken')\n    return _compute(op, value)\n")
        code, out = self.run_checker("a", added)
        self.assertRegex(out, r"(?m)^op tx\.decode: compared=0 agree=0 differ=0 skipped=[1-9]")
        self.assertEqual(code, 1)

    def test_vectors_without_a_record_fail_both_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            for file in STORED.glob("ac-*.jsonl"):
                with file.open(encoding="utf-8") as source:
                    (pathlib.Path(tmp) / file.name).write_text(next(source), encoding="utf-8")
            for letter in "ab":
                with self.subTest(letter):
                    code, out = self.run_checker(letter, vectors=tmp)
                    self.assertEqual(code, 1, out[-2000:])


if __name__ == "__main__":
    unittest.main()
