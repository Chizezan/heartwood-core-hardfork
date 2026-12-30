#!/usr/bin/env python3
"""Tests of tools/id-clean-check.sh on small trees made here: what it refuses, and that it stops with exit 2 where it
could not look. `cargo` is a stand-in that answers `cargo tree` with the words of the real one; nothing is built.

    python3 -W error -B tools/id_clean_check_test.py
"""

import os
import subprocess
import tempfile
import unittest

CHECK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "id-clean-check.sh")

# What `cargo tree -i ring` answers: standard output, standard error, exit code.
NOTHING = ("", "warning: nothing to print.\n", 0)
NO_MATCH = ("", "error: package ID specification `ring` did not match any packages\n", 101)
NO_NETWORK = ("", "error: failed to download `libfuzzer-sys v0.4.13`\n\nCaused by:\n  attempting to make an HTTP request, but --offline was specified\n", 101)
TWO_VERSIONS = ("", "error: specification `ring` is ambiguous\nhelp: re-run this command with one of the following specifications\n  ring@0.16.20\n  ring@0.17.14\n", 101)
FOUND = ("ring v0.17.14\n└── rustls v0.23.31\n", "", 0)

LOCK = 'version = 4\n\n[[package]]\nname = "%s"\nversion = "1.0.0"\n'


class IdCleanCheck(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.join(tmp.name, "tree")
        self.bin = os.path.join(tmp.name, "bin")
        self.write("Cargo.toml", '[workspace]\nmembers = ["packages/lib"]\n')
        self.write("Cargo.lock", LOCK % "lib")
        self.write("packages/lib/Cargo.toml", '[package]\nname = "lib"\n')
        self.write("packages/lib/src/lib.rs", "pub fn one() -> u8 { 1 }\n")
        for own in ("fuzz", "tools/own"):
            self.write(own + "/Cargo.toml", '[package]\nname = "own"\n\n[workspace]\n')
            self.write(own + "/Cargo.lock", LOCK % "own")
        self.write("vendor/published-1.0.0/Cargo.lock", LOCK % "p256")
        self.cargo(NOTHING)

    def path(self, name):
        return os.path.join(self.root, name)

    def write(self, name, text):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "w", encoding="utf-8") as f:
            f.write(text)

    def cargo(self, workspace, fuzz=None):
        """The stand-in: `workspace` answers the tree's own graph, `fuzz` the one of fuzz/ (the same when not given)."""
        os.makedirs(self.bin, exist_ok=True)
        for name, (out, err, code) in (("workspace", workspace), ("fuzz", fuzz or workspace)):
            for end, text in (("out", out), ("err", err), ("rc", str(code))):
                with open(os.path.join(self.bin, f"{name}.{end}"), "w", encoding="utf-8") as f:
                    f.write(text)
        cargo = os.path.join(self.bin, "cargo")
        with open(cargo, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\nhere=${0%/*}; graph=workspace\n'
                    'case " $* " in *" fuzz/Cargo.toml "*) graph=fuzz ;; esac\n'
                    'cat "$here/$graph.out"; cat "$here/$graph.err" >&2; exit "$(cat "$here/$graph.rc")"\n')
        os.chmod(cargo, 0o755)

    def expect(self, code, *said, crates="all", allow=""):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        run = subprocess.run(["sh", CHECK, self.root, allow, crates], env=env, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        self.assertEqual(run.returncode, code, run.stdout)
        for text in said:
            self.assertIn(text, run.stdout)

    def test_a_clean_tree_passes(self):
        self.expect(0, "ring is not in the resolved dependency graph")
        self.expect(0, "no removed name outside the allowlist", crates="lib")

    def test_cargo_saying_that_no_package_is_named_ring_means_it_is_absent(self):
        self.cargo(NO_MATCH)
        self.expect(0, "ring is not in the resolved dependency graph")

    def test_a_removed_name_is_refused_and_an_allowed_file_is_not(self):
        self.write("packages/lib/src/old.rs", "// a mnemonic\n")
        self.expect(1, "packages/lib/src/old.rs names a removed word")
        self.write("allow.txt", "packages/lib/src/old.rs\n")
        self.expect(0, allow="allow.txt")

    def test_a_crate_or_a_folder_that_is_not_there_stops_the_check(self):
        self.expect(2, "packages/nosuch", crates="nosuch")
        self.expect(2, "packages/nosuch", crates="lib,nosuch")
        os.makedirs(self.path("packages/bare"))
        self.expect(2, "packages/bare", crates="bare")
        os.rename(self.path("tools"), self.path("moved"))
        self.expect(2, "tools")

    @unittest.skipIf(os.geteuid() == 0, "uid 0 reads every file")
    def test_a_file_that_cannot_be_read_stops_the_check(self):
        os.chmod(self.path("packages/lib/src/lib.rs"), 0)
        self.expect(2, "packages/lib/src/lib.rs")

    def test_a_banned_crate_is_found_in_every_lockfile_but_the_published_crates_own(self):
        for name in ("Cargo.lock", "fuzz/Cargo.lock", "tools/own/Cargo.lock"):
            with self.subTest(name):
                self.write(name, LOCK % "p256")
                self.expect(1, "a banned classical-signature crate is in a Cargo.lock")
                self.write(name, LOCK % "own")
        self.expect(0)

    def test_a_workspace_without_its_lockfile_stops_the_check(self):
        for name in ("Cargo.lock", "fuzz/Cargo.lock", "tools/own/Cargo.lock"):
            with self.subTest(name):
                os.remove(self.path(name))
                self.expect(2, name)
                self.write(name, LOCK % "own")

    def test_ring_in_either_graph_is_refused(self):
        self.cargo(FOUND, NOTHING)
        self.expect(1, "ring is in the resolved dependency graph")
        self.cargo(NOTHING, FOUND)
        self.expect(1, "ring is in the resolved dependency graph of fuzz/")

    def test_a_graph_that_was_not_read_stops_the_check(self):
        for answer in (NO_NETWORK, TWO_VERSIONS):
            for graphs in ((answer, NOTHING), (NOTHING, answer)):
                with self.subTest(graphs):
                    self.cargo(*graphs)
                    self.expect(2, answer[1].splitlines()[0])


if __name__ == "__main__":
    unittest.main()
