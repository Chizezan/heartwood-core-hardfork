#!/usr/bin/env python3
"""Tests of the lists of deliberate breaks (mutants): each text a list replaces occurs exactly once in the file it names, so
that every break can still be made. A change of the code that moves such a text fails here, long before a run of the breaks.

    python3 -W error -B tools/mutant_texts_test.py
"""

import importlib.util
import os
import unittest

TOOLS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TOOLS)


def mutants(path):
    """The list MUTANTS of the script at `path` under tools/, which is loaded and not run."""
    spec = importlib.util.spec_from_file_location(os.path.basename(path)[:-3].replace("-", "_"), os.path.join(TOOLS, path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.MUTANTS


class MutantTexts(unittest.TestCase):
    def each_occurs_once(self, breaks):
        """`breaks`: (name, path in the repository, old text, new text) of each break."""
        self.assertTrue(breaks)
        wrong = []
        for name, path, old, new in breaks:
            with open(os.path.join(REPO, path), encoding="utf-8") as handle:
                found = handle.read().count(old)
            if found != 1 or old == new:
                wrong.append(f"{name}: its text occurs {found} times in {path}")
        self.assertEqual(wrong, [])

    def test_the_breaks_of_the_asset_rules(self):
        self.each_occurs_once([m[:1] + m[3:6] for m in mutants("difftest/ac-mutants.py") if m[4] is not None])

    def test_the_breaks_of_the_state_rules(self):
        self.each_occurs_once([m[:4] for m in mutants("difftest/explore-mutants.py")])

    def test_the_breaks_of_the_asset_model(self):
        self.each_occurs_once([(name, "tools/seedbed-model/seedbed/" + path, old, new)
                               for name, (path, old, new) in mutants("seedbed-model/mutants.py").items()])


if __name__ == "__main__":
    unittest.main()
