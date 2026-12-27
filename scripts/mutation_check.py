#!/usr/bin/env python3
"""Compile and kill recorded boundary mutations on an isolated source copy.

Only Python's standard library is needed. Never modifies the user's source files;
original bytes on the copy are restored in finally, including on interruption.
A compile error, missing/filtered test, stale pattern, or surviving mutant fails.
So does a focused test that no longer passes when the last row is undone.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = os.name


def run(command, work, env, timeout=600):
    result = subprocess.run(command, cwd=work, env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            encoding="utf-8", errors="replace", timeout=timeout)
    return result.returncode, result.stdout


def part_of(text):
    """`2/3` is the second of three parts. CI runs every part, each in a job of its own."""
    given = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", text)
    if not given or int(given[1]) > int(given[2]):
        raise argparse.ArgumentTypeError(f"expected a part as in 2/3, got {text!r}")
    return int(given[1]), int(given[2])


def share(everything, part):
    """What a part has of a list: every item is in exactly one of the parts."""
    number, count = part
    return everything[number - 1::count]


def mutation_bytes(original, mutation):
    """Match the recorded pattern in the checkout's LF or CRLF convention."""
    before = mutation["before"].encode()
    after = mutation["after"].encode()
    if b"\r\n" in original:
        before = before.replace(b"\n", b"\r\n")
        after = after.replace(b"\n", b"\r\n")
    if original.count(before) != 1:
        raise RuntimeError(f"stale/nonunique before pattern: {mutation['name']}")
    if before == after:
        raise RuntimeError(f"ineffective mutation: {mutation['name']}")
    return before, after


def focus(mutation):
    """A row's test, and whether it is one of the library's own unit tests.

    `"target": "lib"` in a row says so. Then no other test binary is built for it.
    """
    target = mutation.get("target")
    if target not in (None, "lib"):
        raise RuntimeError(f"unknown target {target!r}: {mutation['name']}")
    return mutation["test"], target == "lib"


def runs_here(mutation):
    """Whether this system has what a row is about.

    `"only_on": "posix"` in a row says that its change, or what its test looks at,
    is on Unix alone. Elsewhere the row is left out, and named.
    """
    system = mutation.get("only_on")
    if system not in (None, "posix"):
        raise RuntimeError(f"unknown system {system!r}: {mutation['name']}")
    return system in (None, SYSTEM)


def test_command(name, is_unit_test=False):
    only = ["--lib"] if is_unit_test else []
    return ["cargo", "test", "-p", "trusted-router", "--all-features", *only, name, "--", "--exact"]


def assert_test(output, name, outcome):
    # A cargo compile failure or zero selected tests is not a mutation kill.
    if not re.search(r"^test " + re.escape(name) + r" \.\.\. " + outcome + r"$", output, re.M):
        raise RuntimeError(f"focused test {name!r} did not report {outcome}:\n{output}")


def baseline(mutations, work, env, when):
    """The rows' tests on the sources as they are, where every one of them has to pass.

    After the last row this shows that the tests failed for the rows' changes: one whose
    fixture went missing meanwhile, say, fails whatever a row changes.
    """
    for name, is_unit_test in sorted({focus(mutation) for mutation in mutations}):
        # The first of these builds everything that the crate depends on.
        code, output = run(test_command(name, is_unit_test), work, env, timeout=1800)
        if code:
            raise RuntimeError(f"baseline {when} the rows failed: {name}\n{output}")
        assert_test(output, name, "ok")
        print(f"baseline {when} the rows passed: {name}", flush=True)


def static_probes(work, env, results, part=(1, 1)):
    probes = [
        ("unwrap_used", "fn boundary_probe(v: Option<u8>) -> u8 { v.unwrap() }"),
        ("expect_used", 'fn boundary_probe(v: Option<u8>) -> u8 { v.expect("wire value") }'),
        ("panic", 'fn boundary_probe() { panic!("wire value") }'),
        ("unreachable", 'fn boundary_probe() { unreachable!("wire value") }'),
        ("todo", "fn boundary_probe() { todo!() }"),
        ("unimplemented", "fn boundary_probe() { unimplemented!() }"),
        ("indexing_slicing", "fn boundary_probe(v: &[u8], i: usize) -> u8 { v[i] }"),
        ("unwrap_in_result", 'fn boundary_probe(v: std::result::Result<u8, &str>) -> std::result::Result<u8, &str> { Ok(v.unwrap()) }'),
        ("as_conversions", "fn boundary_probe(v: u64) -> u8 { v as u8 }"),
        ("unwrap_used", 'fn boundary_probe(v: &str) -> http::HeaderValue { http::HeaderValue::from_str(v).unwrap() }'),
        ("unwrap_used", "fn boundary_probe(v: &serde_json::Value) -> &str { v.as_str().unwrap() }"),
    ]
    path = work / "crates/trusted-router/src/lib.rs"
    original = path.read_bytes()
    for index, (lint, source) in share(list(enumerate(probes, 1)), part):
        start = time.monotonic()
        try:
            path.write_bytes(original + ('\n#[allow(dead_code, reason = "Static gate negative probe")]\n' + source + '\n').encode())
            code, output = run(["cargo", "clippy", "-p", "trusted-router", "--lib", "--all-features",
                                "--message-format=json", "--", "-D", "warnings"], work, env)
            diagnostics = []
            for line in output.splitlines():
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                message = item.get("message", {})
                if isinstance(message, dict) and message.get("level") == "error":
                    diagnostics.append((message.get("code") or {}).get("code"))
            if code == 0 or f"clippy::{lint}" not in diagnostics:
                raise RuntimeError(f"static probe {index}/{lint} missed its lint:\n{output}")
            result = {"name": f"static-{index}-{lint}", "result": "rejected", "seconds": round(time.monotonic()-start, 3)}
            results.append(result)
            print(json.dumps(result), flush=True)
        finally:
            path.write_bytes(original)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write a JSON result report")
    parser.add_argument("--part", type=part_of, default=(1, 1), metavar="N/M",
                        help="run only the N-th of M parts of the rows and the probes")
    args = parser.parse_args()
    started = time.monotonic()
    results = []
    left_out = []
    mutations = json.loads((ROOT / "scripts/mutations.json").read_text())
    # Validate every recorded pattern before spending time on any compilation.
    for mutation in mutations:
        source = (ROOT / mutation["file"]).read_bytes()
        mutation_bytes(source, mutation)
        focus(mutation)
        runs_here(mutation)
    mutations = share(mutations, args.part)
    for mutation in mutations:
        if not runs_here(mutation):
            left_out.append(mutation["name"])
            print(f"left out on {SYSTEM}: {mutation['name']}", flush=True)
    mutations = [mutation for mutation in mutations if runs_here(mutation)]
    env = dict(os.environ)
    # A dedicated cache keeps this isolated copy independent of normal cargo work.
    env["CARGO_TARGET_DIR"] = str(ROOT / "target/mutation-check")
    env["CARGO_TERM_COLOR"] = "never"
    # Every row builds the crate again. Built in steps, whatever CI has set for its other
    # builds, and without what only a debugger reads, that takes a tenth of the time.
    env["CARGO_INCREMENTAL"] = "1"
    env["CARGO_PROFILE_DEV_DEBUG"] = "0"
    with tempfile.TemporaryDirectory(prefix="trusted-router-mutations-") as temporary:
        work = Path(temporary)
        for name in ["Cargo.toml", "Cargo.lock", "clippy.toml", "rustfmt.toml", "LICENSE"]:
            shutil.copy2(ROOT / name, work / name)
        for name in ["crates", "tests"]:
            shutil.copytree(ROOT / name, work / name)
        # copy2 preserves old mtimes; the shared cargo cache may otherwise reuse
        # an artifact from a previous temporary root. Force baseline recompilation.
        for source in (work / "crates").rglob("*.rs"):
            source.touch()
        baseline(mutations, work, env, "before")
        for mutation in mutations:
            path = work / mutation["file"]
            original = path.read_bytes()
            before, after = mutation_bytes(original, mutation)
            start = time.monotonic()
            try:
                path.write_bytes(original.replace(before, after, 1))
                code, output = run(test_command(*focus(mutation)), work, env)
                if code == 0:
                    raise RuntimeError(f"SURVIVED: {mutation['name']}\n{output}")
                assert_test(output, mutation["test"], "FAILED")
                result = {"name": mutation["name"], "test": mutation["test"], "result": "killed",
                          "seconds": round(time.monotonic()-start, 3)}
                results.append(result)
                print(json.dumps(result), flush=True)
            finally:
                path.write_bytes(original)
        baseline(mutations, work, env, "after")
        static_probes(work, env, results, args.part)
    probed = len(results) - len(mutations)
    report = {"wall_seconds": round(time.monotonic()-started, 3), "results": results,
              "left_out": left_out, "part": "{}/{}".format(*args.part)}
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(f"PASS: {len(mutations)} rows noticed by their tests; {probed} static probes rejected; "
          f"part {report['part']}; wall time {report['wall_seconds']}s")
    if left_out:
        print(f"left out on {SYSTEM}: {len(left_out)}")


if __name__ == "__main__":
    main()
