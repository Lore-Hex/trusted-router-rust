#!/usr/bin/env python3
"""Negative checks for the gate itself, using simulated cargo outcomes."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import mutation_check as gate


class MutationGateTests(unittest.TestCase):
    def exercise(self, outcome, before="original\nvalue", system="posix", **more):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "source"
            work = Path(temporary) / "copy"
            work.mkdir()
            (root / "scripts").mkdir(parents=True)
            (root / "crates/trusted-router/src").mkdir(parents=True)
            (root / "tests").mkdir()
            relative = "crates/trusted-router/src/lib.rs"
            original = b"original\r\nvalue\r\n"  # restoration must preserve bytes, including CRLF
            (root / relative).write_bytes(original)
            for name in ["Cargo.toml", "Cargo.lock", "clippy.toml", "rustfmt.toml", "LICENSE"]:
                (root / name).write_text("")
            (root / "scripts/mutations.json").write_text(json.dumps([{
                "name": "probe", "file": relative, "before": before,
                "after": "mutation\nvalue", "test": "focused_probe", **more,
            }]))
            error = None
            output = io.StringIO()
            with patch.object(gate, "ROOT", root), \
                    patch.object(gate, "SYSTEM", system), \
                    patch("sys.argv", ["mutation_check.py"]), \
                    patch.object(gate.tempfile, "TemporaryDirectory", return_value=contextlib.nullcontext(str(work))), \
                    patch.object(gate, "run", side_effect=[(0, "test focused_probe ... ok\n"), outcome]) as cargo, \
                    patch.object(gate, "static_probes"), \
                    contextlib.redirect_stdout(output):
                try:
                    gate.main()
                except RuntimeError as caught:
                    error = str(caught)
            self.commands = [call.args[0] for call in cargo.call_args_list]
            self.output = output.getvalue()
            self.assertEqual((root / relative).read_bytes(), original)
            if (work / relative).exists():
                self.assertEqual((work / relative).read_bytes(), original)
            return error, cargo.call_count

    def test_stale_pattern_fails_before_cargo(self):
        error, calls = self.exercise((0, ""), before="stale pattern")
        self.assertIn("stale/nonunique", error)
        self.assertEqual(calls, 0)

    def test_survivor_fails_and_restores_original_bytes(self):
        error, _ = self.exercise((0, "test focused_probe ... ok\n"))
        self.assertIn("SURVIVED", error)

    def test_compile_failure_is_not_a_kill(self):
        error, _ = self.exercise((101, "error: could not compile\n"))
        self.assertIn("did not report FAILED", error)

    def test_filtered_out_test_is_not_a_kill(self):
        error, _ = self.exercise((101, "running 0 tests\n"))
        self.assertIn("did not report FAILED", error)

    def test_real_test_failure_is_a_kill(self):
        error, _ = self.exercise((101, "test focused_probe ... FAILED\n"))
        self.assertIsNone(error)
        for command in self.commands:
            self.assertNotIn("--lib", command)

    def test_a_unit_tests_row_builds_no_other_test_binary(self):
        error, _ = self.exercise((101, "test focused_probe ... FAILED\n"), target="lib")
        self.assertIsNone(error)
        self.assertEqual(len(self.commands), 2)
        for command in self.commands:
            self.assertEqual(command[-4:], ["--lib", "focused_probe", "--", "--exact"])

    def test_an_unknown_target_fails_before_cargo(self):
        error, calls = self.exercise((0, ""), target="library")
        self.assertIn("unknown target 'library': probe", error)
        self.assertEqual(calls, 0)

    def test_a_row_for_unix_alone_runs_there_and_is_left_out_by_name_elsewhere(self):
        survives = (0, "test focused_probe ... ok\n")
        error, calls = self.exercise(survives, only_on="posix")
        self.assertIn("SURVIVED: probe", error)
        self.assertEqual(calls, 2)
        error, calls = self.exercise(survives, system="nt", only_on="posix")
        self.assertIsNone(error)
        self.assertEqual(calls, 0)
        self.assertIn("left out on nt: probe\n", self.output)
        self.assertTrue(self.output.endswith("left out on nt: 1\n"), self.output)

    def test_a_row_for_an_unknown_system_fails_before_cargo(self):
        error, calls = self.exercise((0, ""), only_on="unix")
        self.assertIn("unknown system 'unix': probe", error)
        self.assertEqual(calls, 0)

    def test_a_row_that_is_left_out_is_still_checked_for_its_pattern(self):
        error, calls = self.exercise((0, ""), before="stale pattern", system="nt", only_on="posix")
        self.assertIn("stale/nonunique", error)
        self.assertEqual(calls, 0)


if __name__ == "__main__":
    unittest.main()
