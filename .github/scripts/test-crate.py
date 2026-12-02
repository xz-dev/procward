# SPDX-License-Identifier: BSD-3-Clause
"""Run one native regression against the crate that Cargo would publish."""

import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    suite, test = sys.argv[1:]
    with TemporaryDirectory(prefix="procward-crate-") as tmp:
        work = Path(tmp).resolve()
        packaging = work / "packaging"
        package = ["cargo", "package", "--locked", "--no-verify"]
        subprocess.run([*package, "--target-dir", str(packaging)], check=True)
        (archive,) = (packaging / "package").glob("procward-*.crate")
        with tarfile.open(archive, "r:gz") as crate:
            crate.extractall(work, filter="data")
        source = work / archive.stem
        target_dir = ["--target-dir", str(work / "target")]
        subprocess.run(
            ["cargo", "build", "--locked", *target_dir, "--example", "fixture"],
            cwd=source,
            check=True,
        )
        test_args = ["--", "--exact", "--nocapture", test]
        result = subprocess.run(
            ["cargo", "test", "--locked", *target_dir, "--test", suite, *test_args],
            cwd=source,
            check=False,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
        )
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        if "running 1 test" not in result.stdout.splitlines():
            raise SystemExit(f"Packaged regression did not execute: {suite}::{test}")


if __name__ == "__main__":
    main()
