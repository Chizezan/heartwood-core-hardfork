#!/usr/bin/env python3
"""Tests of run_suite.py: a program that cannot start, that writes no record, or whose exit code disagrees with its record
fails the suite, whatever an earlier run left under runs/. A copy of the suite runs beside a stand-in for `m3.py`.

    python3 -W error -B tools/finality-model/run_suite_test.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# A program that writes `record` to the file named by --out and ends with `code`, as m1.py to m5.py do.
PROGRAM = """import sys
with open(sys.argv[sys.argv.index("--out") + 1], "w") as f:
    f.write({record!r})
sys.exit({code})
"""
HOLDS = '{"violation": null, "states": 5}'
BROKEN = '{"violation": {"invariant": "I-1"}, "states": 5}'


class RunSuite(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        shutil.copy(os.path.join(HERE, "run_suite.py"), self.dir)

    def suite(self, program, name="m3-loss-confirm-raised", script="m3.py"):
        with open(os.path.join(self.dir, script), "w", encoding="utf-8") as f:
            f.write(program)
        run = subprocess.run([sys.executable, "-B", "run_suite.py", "--only", name], cwd=self.dir, text=True, check=False,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return run.returncode, run.stdout

    def passes(self, program, **which):
        code, out = self.suite(program, **which)
        self.assertEqual((code, "all runs as expected" in out), (0, True), out)

    def fails(self, program, **which):
        """The suite ends with 1, names the run and still writes its line."""
        code, out = self.suite(program, **which)
        name = which.get("name", "m3-loss-confirm-raised")
        self.assertEqual((code, "all runs as expected" in out), (1, False), out)
        self.assertIn("UNEXPECTED: " + name, out)
        self.assertIn('"outcome": ', out)

    def test_a_run_that_ends_as_expected_passes(self):
        self.passes(PROGRAM.format(record=HOLDS, code=0))
        self.passes(PROGRAM.format(record=BROKEN, code=1), name="m3-loss-confirm-unbounded")

    def test_a_violation_that_is_not_expected_fails(self):
        self.fails(PROGRAM.format(record=BROKEN, code=1))

    def test_a_violation_that_is_missing_fails(self):
        self.fails(PROGRAM.format(record=HOLDS, code=0), name="m3-loss-confirm-unbounded")

    def test_a_program_that_cannot_start_fails_after_a_run_that_passed(self):
        self.passes(PROGRAM.format(record=HOLDS, code=0))
        self.fails("def broken(:\n")

    def test_a_program_that_cannot_start_fails_without_an_earlier_run(self):
        self.fails("def broken(:\n")

    def test_a_program_that_writes_no_record_fails(self):
        self.passes(PROGRAM.format(record=HOLDS, code=0))
        self.fails("")

    def test_half_a_record_fails(self):
        self.fails(PROGRAM.format(record=HOLDS[:10], code=0))

    def test_an_exit_code_that_disagrees_with_the_record_fails(self):
        for record, code, name in ((HOLDS, 1, "m3-loss-confirm-raised"), (HOLDS, 3, "m3-loss-confirm-raised"),
                                   (BROKEN, 0, "m3-loss-confirm-unbounded"), (BROKEN, 3, "m3-loss-confirm-unbounded")):
            with self.subTest(record=record, code=code):
                self.setUp()                 # a partial run keeps the rows of the runs before it
                self.fails(PROGRAM.format(record=record, code=code), name=name)

    def test_a_documented_open_mutation_still_has_to_run(self):
        open_run = {"name": "m1-mut-no_mhpf_lower_bound", "script": "m1.py"}
        self.passes(PROGRAM.format(record=HOLDS, code=0), **open_run)
        self.fails("def broken(:\n", **open_run)


if __name__ == "__main__":
    unittest.main()
