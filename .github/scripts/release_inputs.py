# SPDX-License-Identifier: BSD-3-Clause
"""Comparable inputs for existing native and guest release builds."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import zlib


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()


def input_record(target, opt_level, env, dist_env=None):
    key = "CARGO_TARGET_" + target.replace("-", "_").upper()
    flags = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_INCREMENTAL", "CARGO_PROFILE_DEV_LTO",
             "CARGO_PROFILE_DEV_OPT_LEVEL", key + "_LINKER", key + "_RUSTFLAGS")
    root = Path.cwd()
    source = command("git", "-c", f"safe.directory={root}", "rev-parse", "HEAD")
    record = {
        "schema": 1,
        "source": source,
        "target": target,
        "lockfile_sha256": hashlib.sha256(Path("Cargo.lock").read_bytes()).hexdigest(),
        "rustc": command("rustc", "-vV"),
        "cargo": command("cargo", "-V"),
        "dist_opt_level": opt_level,
        "dist_flags": {name: dist_env[name] for name in flags if dist_env is not None and name in dist_env},
        "debug_flags": {name: env[name] for name in flags if name in env},
        "packaging": {"python": platform.python_version(), "zlib": zlib.ZLIB_RUNTIME_VERSION},
        "os": {"system": platform.system(), "release": platform.release(), "version": platform.version()},
    }
    if "ImageOS" in env and "ImageVersion" in env:
        record["hosted_image"] = [env["ImageOS"], env["ImageVersion"]]
    if sys.platform == "win32":
        lld = env["PROCWARD_WINDOWS_LLD"]
        record["native_tools"] = {
            "lld": command(lld, "-flavor", "link", "--version"),
            "lld_sha256": hashlib.sha256(Path(lld).read_bytes()).hexdigest(),
            "library_search": (Path(env["PROCWARD_WINDOWS_NATVIS"]) / "library-search.txt").read_text().splitlines(),
            "canonical_source": str(root),
            "canonical_target": env["CARGO_TARGET_DIR"],
        }
        if not record["native_tools"]["library_search"]:
            raise RuntimeError("missing Windows VC/SDK library search record")
    elif sys.platform == "darwin":
        record["native_tools"] = {"compiler": command("xcrun", "clang", "--version"),
                                  "sdk_build": command("xcrun", "--show-sdk-build-version"),
                                  "xcode": command("xcodebuild", "-version")}
    else:
        if sys.platform.startswith("freebsd"):
            packages = command("pkg", "query", "-a", "%n=%v")
        else:
            guest_release = Path("/etc/os-release").read_text()
            record["guest_release"] = guest_release
            packages = (command("apk", "info", "-v") if "ID=alpine" in guest_release
                        else command("dpkg-query", "-W", "--showformat=${binary:Package}=${Version}\\n"))
        record["packages"] = sorted(packages.splitlines())
        record["native_tools"] = {"compiler": command(env.get(key + "_LINKER", "cc"), "--version"),
                                  "linker": command("ld", "--version")}
    return record


def write_inputs(output, target, opt_level, env, dist_env=None):
    record = input_record(target, opt_level, env, dist_env)
    (output / "build-inputs.json").write_bytes((json.dumps(record, sort_keys=True, indent=2) + "\n").encode("utf-8"))
