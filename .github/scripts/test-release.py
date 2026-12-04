# SPDX-License-Identifier: BSD-3-Clause
"""External release boundaries: tag eligibility, missing targets, tampered bytes."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest.mock import patch
import zipfile


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = load("release-assets")
dist = load("build-dist")
release_inputs = load("release_inputs")
windows_release = load("build-windows-release")


def build_fixture_set(root):
    root.mkdir(exist_ok=True)
    for target in release.TARGETS:
        output = root / target
        output.mkdir()
        binary = root / ("procward.exe" if "windows" in target else "procward")
        binary.write_bytes(b"newly-authored test binary\n")
        dist.package(binary, target, False, output)
        binary.write_bytes(b"debug fixture with symbols\n")
        if "windows" in target:
            binary.with_suffix(".pdb").write_bytes(b"test PDB" * 256)
        elif "darwin" in target:
            dwarf = binary.with_name(binary.name + ".dSYM") / "Contents/Resources/DWARF" / binary.name
            dwarf.parent.mkdir(parents=True, exist_ok=True)
            dwarf.write_bytes(b"test DWARF" * 256)
        dist.package(binary, target, True, output)
        binary.unlink()
    release.manifest(root, write=True)


class ReleaseTests(unittest.TestCase):
    def test_only_matching_stable_tag_push_can_publish(self):
        self.assertTrue(release.eligible("push", "refs/tags/v0.1.0", "0.1.0"))
        for ref in ("refs/heads/main", "refs/tags/v0.1.1", "refs/tags/v0.1.0-rc.1", "refs/tags/v00.1.0", "refs/tags/v0.1.0/extra"):
            with self.assertRaises(ValueError):
                release.eligible("push", ref, "0.1.0")
        with self.assertRaises(ValueError):
            release.eligible("pull_request", "refs/tags/v0.1.0", "0.1.0")
        # A dispatch on a real release tag still cannot sign or publish.
        self.assertFalse(release.eligible("workflow_dispatch", "refs/tags/v0.1.0", "0.1.0"))

    def test_linux_measurement_refuses_before_any_product_probe(self):
        with (patch.object(dist.sys, 'platform', 'linux'),
              patch.object(dist, 'run', side_effect=RuntimeError('guard refused')) as command):
            with self.assertRaisesRegex(RuntimeError, 'guard refused'):
                dist.startup(Path('/nonexistent/product'), '')
        command.assert_called_once_with(dist.sys.executable, 'ci/linux-test-guard.py', '--check-only')

    def test_dynamic_dependencies_are_read_in_every_readelf_format(self):
        gnu = " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
        elftc = " 0x0000000000000001 NEEDED               Shared library: [libutil.so.9]\n 0x0000000000000001 NEEDED               Shared library: [libc.so.7]\n"
        self.assertEqual(dist.needed_libraries(gnu), ["libc.so.6"])
        self.assertEqual(dist.needed_libraries(elftc), ["libutil.so.9", "libc.so.7"])
        # libutil's soname differs across supported FreeBSD releases.
        self.assertNotIn("libutil.so.9", dist.ALLOWED_NEEDED)
        self.assertNotIn("libutil.so.7", dist.ALLOWED_NEEDED)

    def test_windows_release_keeps_static_crt_flags(self):
        for target in windows_release.ARCH:
            flags = windows_release.encoded_flags(Path.cwd(), Path("probe-linker.exe"), target).split("\x1f")
            self.assertEqual(flags[:2], ["-C", "target-feature=+crt-static"])
            self.assertIn("-Clink-arg=/Brepro", flags)

    def test_release_input_records_ignore_run_identity_but_track_effective_tools(self):
        commands = {"rustc": "rustc 1.100.1", "cargo": "cargo 1.100.1", "git": "a" * 40,
                    "xcrun": "Apple SDK 123", "xcodebuild": "Xcode 17"}
        target = "aarch64-apple-darwin"
        with (patch.object(release_inputs.sys, "platform", "darwin"),
              patch.object(release_inputs, "command", side_effect=lambda name, *_: commands[name])):
            one = release_inputs.input_record(target, "z", {"GITHUB_RUN_ID": "123", "GITHUB_WORKSPACE": "/a"})
            with patch.object(release_inputs.Path, "cwd", return_value=Path("/different-checkout")):
                two = release_inputs.input_record(target, "z", {"GITHUB_RUN_ID": "456", "GITHUB_WORKSPACE": "/b"})
            self.assertEqual(one, two)
            for tool, version in (("rustc", "new Rust"), ("xcrun", "new SDK")):
                with patch.dict(commands, {tool: version}):
                    self.assertNotEqual(one, release_inputs.input_record(target, "z", {}))
            self.assertNotEqual(one, release_inputs.input_record(target, "z", {"ImageOS": "macos15", "ImageVersion": "changed"}))
            self.assertNotEqual(one, release_inputs.input_record(target, "z", {"RUSTFLAGS": "-C opt-level=2"}))
            with patch.object(release_inputs.zlib, "ZLIB_RUNTIME_VERSION", "changed"):
                self.assertNotEqual(one, release_inputs.input_record(target, "z", {}))

    def test_windows_debugger_requires_pdb_symbol_and_rust_line(self):
        lines = [
            r"(private pdb symbols) C:\fixture\procward.pdb",
            "00007ff7`489360b0 procward!procward::main (void)",
            r"[C:\procward-src\src\main.rs @ 39]",
        ]
        with patch.dict(windows_release.os.environ, {"ProgramFiles(x86)": "C:/Program Files (x86)"}):
            with patch.object(windows_release.subprocess, "check_output", return_value="\n".join(lines)):
                windows_release.verify_symbols(Path("procward.exe"), "x64")
            for i in range(len(lines)):
                with (patch.object(windows_release.subprocess, "check_output", return_value="\n".join(lines[:i] + lines[i + 1:])),
                      self.assertRaisesRegex(RuntimeError, "did not load the PDB")):
                    windows_release.verify_symbols(Path("procward.exe"), "arm64")

    def test_packaging_requires_unchanged_measured_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            binary = output / "procward"
            binary.write_bytes(b"measured executable")
            report = {"dist_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
            (output / "measurements.json").write_text(json.dumps(report))
            self.assertEqual(dist.tested_measurement(binary, output), report)
            binary.write_bytes(b"rebuilt or changed executable")
            with self.assertRaisesRegex(RuntimeError, "binary changed"):
                dist.tested_measurement(binary, output)

    def test_all_targets_and_frozen_embedded_bytes_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build_fixture_set(root)
            release.manifest(root)
            archive = root / release.TARGETS[0] / f"procward-{release.TARGETS[0]}.zip"
            original = archive.read_bytes()
            archive.unlink()
            with self.assertRaises(ValueError):
                release.manifest(root)  # A successful subset is not publishable.
            archive.write_bytes(original + b"tampered after attestation")
            with self.assertRaisesRegex(ValueError, "SHA256SUMS mismatch"):
                release.manifest(root)
            archive.write_bytes(original)
            binary = root / release.TARGETS[0] / "procward"
            binary.write_bytes(b"changed extracted binary")
            with self.assertRaisesRegex(ValueError, "binary differs"):
                release.manifest(root)

    def test_packaging_is_independent_of_path_and_mtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            targets = ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "aarch64-pc-windows-msvc")
            for target in targets:
                with self.subTest(target=target):
                    archives = []
                    for index, mtime in enumerate((1_600_000_000, 1_700_000_000)):
                        source = root / target / f"build-{index}"
                        output = source / "output"
                        output.mkdir(parents=True)
                        binary = source / ("procward.exe" if "windows" in target else "procward")
                        inputs = {binary: b"fixture"}
                        if "windows" in target:
                            inputs[binary.with_suffix(".pdb")] = b"PDB"
                        elif "darwin" in target:
                            symbols = source / "procward.dSYM" / "Contents"
                            inputs[symbols / "Resources" / "DWARF" / "procward"] = b"DWARF"
                            inputs[symbols / "Info.plist"] = b"plist"
                        for path, data in inputs.items():
                            path.parent.mkdir(parents=True, exist_ok=True)
                            path.write_bytes(data)
                            path.chmod(0o700 if index else 0o640)
                            os.utime(path, (mtime, mtime))
                        dist.package(binary, target, True, output)
                        archives.append(output / f"procward-{target}-debug.zip")
                    self.assertEqual(archives[0].read_bytes(), archives[1].read_bytes())
                    with zipfile.ZipFile(archives[0]) as bundle:
                        names = {binary.name, "LICENSE", "README.md", "third-party-licenses.md"}
                        names.update(p.relative_to(source).as_posix() for p in inputs if p != binary)
                        self.assertEqual(bundle.namelist(), sorted(names))
                        for info in bundle.infolist():
                            mode = 0o755 if info.filename == binary.name else 0o644
                            self.assertEqual(info.external_attr >> 16, stat.S_IFREG | mode)
                            self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))

    def test_release_comparison_distinguishes_bytes_and_invalid_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = root / "first", root / "second"
            build_fixture_set(first)
            shutil.copytree(first, second)
            release.compare_archives(first, second)
            target = release.TARGETS[0]
            output = second / target
            binary = output / "procward"
            archive = output / f"procward-{target}.zip"
            original = archive.read_bytes()
            with zipfile.ZipFile(archive) as bundle:
                entries = [(i, bundle.read(i)) for i in bundle.infolist()]
            info, data = entries[0]
            info.date_time = (2020, 1, 1, 0, 0, 0)
            with zipfile.ZipFile(archive, "w") as bundle:
                for entry, payload in entries:
                    bundle.writestr(entry, payload)
            with self.assertRaisesRegex(ValueError, "SHA256SUMS mismatch"):
                release.compare_archives(first, second)
            release.manifest(second, write=True)
            with self.assertRaisesRegex(ValueError, "ZIP metadata or encoding differs"):
                release.compare_archives(first, second)
            binary.write_bytes(data + b"changed payload")
            with zipfile.ZipFile(archive, "w") as bundle:
                for entry, payload in entries:
                    bundle.writestr(entry, binary.read_bytes() if entry.filename == binary.name else payload)
            release.manifest(second, write=True)
            with self.assertRaisesRegex(ValueError, "different members: procward"):
                release.compare_archives(first, second)
            archive.unlink()
            with self.assertRaisesRegex(ValueError, "missing.*packages"):
                release.compare_archives(first, second)


if __name__ == "__main__":
    unittest.main()
