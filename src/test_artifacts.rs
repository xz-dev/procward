// SPDX-License-Identifier: BSD-3-Clause
use std::path::PathBuf;

pub(crate) fn fixture_directory() -> PathBuf {
    if let Some(path) = std::env::var_os("PROCWARD_TEST_BIN_DIR") {
        return path.into();
    }
    // Binary unit tests do not get CARGO_BIN_EXE_procward. Locate the final
    // artifacts without relying on the depth of Cargo's intermediate outputs.
    let test = std::env::current_exe().expect("unit test executable path");
    test.ancestors()
        .skip(1)
        .find(|dir| dir.join("procward").is_file() && dir.join("examples/fixture").is_file())
        .expect("build --bins --examples first, or set PROCWARD_TEST_BIN_DIR to their profile directory")
        .to_path_buf()
}
