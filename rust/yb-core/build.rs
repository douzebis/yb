// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Record where libfido2 and libpcsclite are, when the build can tell
//! (spec 0066 S2.3).  Nothing is linked: yb-core loads them at run time
//! (`src/sys/`), and the recorded path is the second place it looks, after
//! the environment.  When neither the build environment nor pkg-config
//! knows the library, nothing is recorded and the build goes on: the
//! run-time search then relies on the dynamic loader.
//!
//! On Nix, the recorded path is a store path: Nix finds it in the binary
//! and keeps the library in the package's closure, so the nixpkgs recipe
//! needs no change (spec 0066 G3).

use std::path::PathBuf;

/// A library to look for: its pkg-config name, minimum version, the
/// variable a packager may set instead, the soname to find in its
/// directory, and the variable that carries the result to the code.
struct Library {
    pkg_config: &'static str,
    min_version: &'static str,
    build_env: &'static str,
    soname: &'static str,
    recorded_env: &'static str,
}

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let mut libraries = Vec::new();
    // No FIDO2 on Windows (spec 0028 D9).
    if target_os != "windows" {
        libraries.push(Library {
            pkg_config: "libfido2",
            min_version: "1.10",
            build_env: "YB_LIBFIDO2_PATH",
            soname: if target_os == "macos" {
                "libfido2.1.dylib"
            } else {
                "libfido2.so.1"
            },
            recorded_env: "YB_RECORDED_LIBFIDO2",
        });
    }
    // macOS and Windows link their system PC/SC library.
    if target_os != "macos" && target_os != "windows" {
        libraries.push(Library {
            pkg_config: "libpcsclite",
            min_version: "1",
            build_env: "YB_LIBPCSCLITE_PATH",
            soname: "libpcsclite.so.1",
            recorded_env: "YB_RECORDED_LIBPCSCLITE",
        });
    }
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    for library in &libraries {
        println!("cargo:rerun-if-env-changed={}", library.build_env);
        if let Some(path) = find(library) {
            println!(
                "cargo:rustc-env={}={}",
                library.recorded_env,
                path.display()
            );
        }
    }
}

/// The library's path: from the packager's variable, else from
/// pkg-config's library directory, if the soname is there.
fn find(library: &Library) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(library.build_env).filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    let found = pkg_config::Config::new()
        .atleast_version(library.min_version)
        .cargo_metadata(false)
        .env_metadata(false)
        .probe(library.pkg_config)
        .ok()?;
    found
        .link_paths
        .iter()
        .map(|dir| dir.join(library.soname))
        .find(|path| path.exists())
}
