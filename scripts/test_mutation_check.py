#!/usr/bin/env python3
"""Negative checks for the gate itself, using simulated cargo outcomes."""
import argparse
import contextlib
import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import mutation_check as gate


PASSES = (0, "test focused_probe ... ok\n")


class MutationGateTests(unittest.TestCase):
    def exercise(self, outcome, before="original\nvalue", system="posix", part=None, others=(),
                 afterwards=PASSES, **more):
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
            }, *({"name": name, "file": relative, "before": "value", "after": name,
                  "test": "focused_probe"} for name in others)]))
            error = None
            output = io.StringIO()
            with patch.object(gate, "ROOT", root), \
                    patch.object(gate, "SYSTEM", system), \
                    patch("sys.argv", ["mutation_check.py", *(["--part", part] if part else [])]), \
                    patch.object(gate.tempfile, "TemporaryDirectory", return_value=contextlib.nullcontext(str(work))), \
                    patch.object(gate, "run", side_effect=[PASSES, outcome, afterwards]) as cargo, \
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

    def test_a_crash_of_the_tests_process_is_not_a_kill(self):
        for said in ["", "test focused_probe ... "]:
            error, _ = self.exercise((101, f"running 1 test\n{said}memory allocation of 9 bytes failed\n"
                                           "error: test failed, to rerun pass `--lib`\n\nCaused by:\n"
                                           "  process didn't exit successfully (signal: 6, SIGABRT)\n"))
            self.assertIn("did not report FAILED", error)

    def test_a_test_that_fails_without_a_change_at_the_end_fails_the_run(self):
        fails = (101, "test focused_probe ... FAILED\n")
        error, calls = self.exercise(fails, afterwards=fails)
        self.assertIn("baseline after the rows failed: focused_probe", error)
        self.assertEqual(calls, 3)
        self.assertNotIn("PASS", self.output)

    def test_real_test_failure_is_a_kill(self):
        error, _ = self.exercise((101, "test focused_probe ... FAILED\n"))
        self.assertIsNone(error)
        for command in self.commands:
            self.assertNotIn("--lib", command)

    def test_a_unit_tests_row_builds_no_other_test_binary(self):
        error, _ = self.exercise((101, "test focused_probe ... FAILED\n"), target="lib")
        self.assertIsNone(error)
        self.assertEqual(len(self.commands), 3)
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

    def test_a_part_runs_its_own_rows_and_no_others(self):
        dies = (101, "test focused_probe ... FAILED\n")
        for part, name in [("1/2", "probe"), ("2/2", "other")]:
            error, calls = self.exercise(dies, part=part, others=["other"])
            self.assertIsNone(error)
            self.assertEqual(calls, 3)
            self.assertIn(f'"name": "{name}"', self.output)
            self.assertIn(f"PASS: 1 rows noticed by their tests; 0 static probes rejected; part {part};", self.output)

    def test_a_part_checks_the_patterns_of_all_rows(self):
        error, calls = self.exercise((0, ""), before="stale pattern", part="2/2", others=["other"])
        self.assertIn("stale/nonunique", error)
        self.assertEqual(calls, 0)

    def test_every_row_is_in_exactly_one_part(self):
        rows = list(range(11))
        for count in range(1, 13):
            parts = [gate.share(rows, (number, count)) for number in range(1, count + 1)]
            self.assertEqual(sorted(sum(parts, [])), rows)
        self.assertEqual(gate.part_of("2/3"), (2, 3))
        for wrong in ["", "3", "0/3", "4/3", "1/0", "1/3/5", "a/b", "-1/3", " 1/3"]:
            with self.assertRaises(argparse.ArgumentTypeError):
                gate.part_of(wrong)

    def test_the_workflow_runs_every_part_on_every_system(self):
        workflow = (gate.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        job = re.search(r"^  mutations:\n(?:    .*\n|\n)+", workflow, re.M).group()
        parts = json.loads(re.search(r"^ +part: (\[.*\])$", job, re.M).group(1))
        self.assertEqual(parts, list(range(1, len(parts) + 1)))
        self.assertIn(f"mutation_check.py --part ${{{{ matrix.part }}}}/{len(parts)}\n", job)
        self.assertIn(" os: [ubuntu-latest, macos-latest, windows-latest]\n", job)

    def test_a_row_that_is_left_out_is_still_checked_for_its_pattern(self):
        error, calls = self.exercise((0, ""), before="stale pattern", system="nt", only_on="posix")
        self.assertIn("stale/nonunique", error)
        self.assertEqual(calls, 0)


if __name__ == "__main__":
    unittest.main()
