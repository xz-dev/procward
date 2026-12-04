# SPDX-License-Identifier: BSD-3-Clause
"""Branch-only native Windows experiment; do not publish its products."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys


def command(*args, cwd=None, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True, errors="replace", stderr=subprocess.STDOUT)


def native_debugger(arch):
    # The native SDK debugger is optional on hosted runner images. Report its
    # absence separately from binary differences rather than treating it as a pass.
    base = Path(os.environ["ProgramFiles(x86)"]) / "Windows Kits" / "10" / "Debuggers"
    cdb = base / arch / "cdb.exe"
    return cdb if cdb.is_file() else None


def verify_symbols(cdb, executable):
    output = command(
        str(cdb), "-sins", "-netsyms:no", "-ses", "-y", str(executable.parent),
        "-c", ".reload /f procward.exe; lmvm procward; x procward!main; q",
        str(executable), "--version", cwd=executable.parent,
    )
    pdb = re.search(r"\((?:private )?pdb symbols(?: & lines)?\)[^\r\n]*[\\/]procward\.pdb", output, re.IGNORECASE)
    resolved = re.search(r"(?im)^\s*[\da-f`]+\s+procward!main(?:\s|$)", output)
    if not pdb or not resolved:
        raise RuntimeError(f"No matching PDB and procward!main in debugger output:\n{output}")
    print(pdb.group(0).strip(), resolved.group(0).strip(), flush=True)


def build(tree, target, mode):
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(tree / f"probe-{mode}")
    if mode != "baseline":
        env["CARGO_INCREMENTAL"] = "0"
        flags = [
            f"--remap-path-prefix={tree}=C:/procward-src",
            "-Clink-arg=/Brepro", "-Clink-arg=/INCREMENTAL:NO", "-Clink-arg=/PDBALTPATH:%_PDB%",
        ]
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    prefix = ["cargo", "build", "--locked", "--target", target, "--bin", "procward"]
    for profile in ("dist", "dev"):
        subprocess.run([*prefix, "--profile", profile], cwd=tree, env=env, check=True)
    root = Path(env["CARGO_TARGET_DIR"]) / target
    return [root / name for name in ("dist/procward.exe", "debug/procward.exe", "debug/procward.pdb")]


def compare(first, second):
    equal = []
    for name, x, y in zip(("dist/procward.exe", "debug/procward.exe", "debug/procward.pdb"), first, second, strict=True):
        matching = x == y
        print(f"{name}: equal={matching} {hashlib.sha256(x).hexdigest()} {hashlib.sha256(y).hexdigest()}", flush=True)
        equal.append(matching)
    return all(equal)


def build_at_fixed_root(trees, target, cdb):
    """Rebuild entire trees without reusing objects at the same physical path."""
    root = trees[0].parent / "canonical-build-root"
    evidence = Path(os.environ["RUNNER_TEMP"]) / "procward-pdb-comparison"
    evidence.mkdir()
    outputs = []
    for index, tree in enumerate(trees, 1):
        command("git", "worktree", "add", "--detach", str(root), os.environ["GITHUB_SHA"], cwd=tree)
        try:
            files = build(root, target, "msvc")
            outputs.append([f.read_bytes() for f in files])
            (evidence / f"fixed-root-{index}.exe").write_bytes(outputs[-1][1])
            (evidence / f"fixed-root-{index}.pdb").write_bytes(outputs[-1][2])
            if cdb:
                verify_symbols(cdb, files[1])
        finally:
            command("git", "worktree", "remove", "--force", str(root), cwd=tree)
    return compare(*outputs) and cdb is not None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("target", choices=["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"])
    p.add_argument("trees", nargs=2, type=Path)
    args = p.parse_args()
    trees = [p.resolve() for p in args.trees]
    rust = command("rustc", "-vV")
    print(rust, flush=True)
    if sys.platform != "win32" or f"host: {args.target}" not in rust.splitlines():
        raise RuntimeError("Require a native Windows build of the requested architecture")
    if trees[0] == trees[1] or any(command("git", "rev-parse", "HEAD", cwd=t).strip() != os.environ["GITHUB_SHA"] for t in trees):
        raise RuntimeError("Require two checkout paths with the same exact runner SHA")
    cdb = native_debugger({"x86_64": "x64", "aarch64": "arm64"}[args.target.split("-")[0]])
    print(f"Native CDB: {cdb or 'not available'}", flush=True)
    proven = []
    for mode in ("baseline", "msvc"):
        print(f"=== {mode} ===", flush=True)
        try:
            first, second = [build(t, args.target, mode) for t in trees]
            payloads = [[f.read_bytes() for f in files] for files in (first, second)]
            equal = compare(*payloads)
            if mode == "msvc" and not equal:
                for index, tree in enumerate(trees):
                    token = tree.name.encode()
                    pdb = payloads[index][-1]
                    print(f"PDB references to {tree.name!r}: ASCII={pdb.count(token)} UTF16={pdb.count(tree.name.encode('utf-16le'))}", flush=True)
            if cdb:
                for files in (first, second):
                    verify_symbols(cdb, files[1])
                if equal and mode != "baseline":
                    proven.append(mode)
        except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
            print(f"{mode}: {exc}\n{getattr(exc, 'stdout', '') or ''}", flush=True)
    print("=== msvc-fixed-root ===", flush=True)
    if build_at_fixed_root(trees, args.target, cdb):
        proven.append("msvc-fixed-root")
    if not proven:
        sys.exit("No candidate proved byte-identical dist/debug PE and PDB with native symbol resolution")
    print(f"Verified native candidate(s): {', '.join(proven)}", flush=True)


if __name__ == "__main__":
    main()
