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


def build(tree, target, linker):
    env = os.environ.copy()
    target_dir = tree / "probe-natvis"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_INCREMENTAL"] = "0"
    env["CARGO_PROFILE_DEV_LTO"] = "thin"
    flags = [
        f"--remap-path-prefix={tree}=C:/procward-src",
        "-Clink-arg=/Brepro", "-Clink-arg=/INCREMENTAL:NO", "-Clink-arg=/PDBALTPATH:%_PDB%",
        "-Clink-arg=/pdbsourcepath:C:/procward-src",
    ]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    sysroot = Path(command("rustc", "--print", "sysroot", cwd=tree).strip())
    lld = sysroot / "lib" / "rustlib" / target / "bin" / "rust-lld.exe"
    if not lld.is_file():
        raise RuntimeError(f"Missing native bundled LLD: {lld}")
    env["PROCWARD_TEST_REAL_LLD"] = str(lld)
    prefix = ["cargo", "rustc", "--locked", "--target", target, "--bin", "procward"]
    for profile in ("dist", "dev"):
        env["PROCWARD_TEST_NATVIS_ROOT"] = str(target_dir / f"stable-natvis-{profile}")
        if profile == "dev":
            env["PROCWARD_TEST_REQUIRE_NATVIS"] = "1"
        subprocess.run([*prefix, "--profile", profile, "--", f"-Clinker={linker}", "-Clinker-flavor=msvc"], cwd=tree, env=env, check=True)
    print("Staged Natvis:", sorted(p.name for p in (target_dir / "stable-natvis-dev").glob("*.natvis")), flush=True)
    root = target_dir / target
    return [root / name for name in ("dist/procward.exe", "debug/procward.exe", "debug/procward.pdb")]


def compare(first, second):
    equal = []
    for name, x, y in zip(("dist/procward.exe", "debug/procward.exe", "debug/procward.pdb"), first, second, strict=True):
        matching = x == y
        print(f"{name}: equal={matching} {hashlib.sha256(x).hexdigest()} {hashlib.sha256(y).hexdigest()}", flush=True)
        equal.append(matching)
    return all(equal)


def build_at_fixed_root(trees, target, cdb, linker):
    """Rebuild entire trees without reusing objects at the same physical path."""
    root = trees[0].parent / "canonical-build-root"
    evidence = Path(os.environ["RUNNER_TEMP"]) / "procward-pdb-comparison"
    evidence.mkdir()
    outputs = []
    for index, tree in enumerate(trees, 1):
        command("git", "worktree", "add", "--detach", str(root), os.environ["GITHUB_SHA"], cwd=tree)
        try:
            files = build(root, target, linker)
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
    linker = Path(os.environ["RUNNER_TEMP"]) / "procward-probe-linker.exe"
    source = Path(__file__).with_name("probe-natvis-linker.rs").resolve()
    subprocess.run(["rustc", "--edition=2024", str(source), "-o", str(linker)], check=True)
    proven = []
    first, second = [build(t, args.target, linker) for t in trees]
    print("=== Natvis normalization: different checkout paths ===", flush=True)
    equal = compare(*[[f.read_bytes() for f in files] for files in (first, second)])
    if cdb:
        for files in (first, second):
            verify_symbols(cdb, files[1])
        if equal:
            proven.append("Natvis normalization across different checkout paths")
    print("=== Natvis normalization: fixed physical path ===", flush=True)
    if build_at_fixed_root(trees, args.target, cdb, linker):
        proven.append("Natvis normalization at fixed physical path")
    if not proven:
        sys.exit("No candidate proved byte-identical dist/debug PE and PDB with native symbol resolution")
    print(f"Verified native candidate(s): {', '.join(proven)}", flush=True)


if __name__ == "__main__":
    main()
