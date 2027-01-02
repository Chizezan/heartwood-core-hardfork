#!/usr/bin/env python3
"""Tests of the Makefile's GATE_TESTED, the paths whose change makes a gate record out of date: the list holds what the
gate commands read, and every path of it is in the tree.

    python3 -W error -B tools/gate_tested_test.py
"""

import os
import subprocess
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# What `difftest` and the models judge the code against, and what the build is made of beside packages/.
READ = ("vectors", "tools/idref", "tools/seedbed-model", "tools/finality-ref", "vendor", ".cargo")


def tested():
    """GATE_TESTED as the Makefile sets it, whatever the environment says."""
    env = {k: v for k, v in os.environ.items() if k not in ("GATE_TESTED", "MAKEFLAGS", "MAKEFILES", "MAKELEVEL")}
    out = subprocess.run(["make", "-s", "--no-print-directory", "--eval", "print-tested: ; @echo $(GATE_TESTED)", "print-tested"],
                         cwd=REPO, env=env, text=True, stdout=subprocess.PIPE, check=True).stdout
    return out.split()


class GateTested(unittest.TestCase):
    def test_a_record_goes_out_of_date_with_the_vectors_the_references_and_the_vendored_crates(self):
        self.assertEqual([path for path in READ if path not in tested()], [])

    def test_every_tested_path_is_in_the_tree(self):
        self.assertEqual([path for path in tested() if not os.path.exists(os.path.join(REPO, path))], [])


if __name__ == "__main__":
    unittest.main()
