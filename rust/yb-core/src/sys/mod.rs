// SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! C libraries loaded at run time (spec 0066 Part 2): libfido2, and
//! libpcsclite on Linux and the BSDs.  Nothing is linked at build time, so
//! building needs no C library; a library is opened the first time it is
//! needed, and kept for the life of the process.
//!
//! Where a library is looked for (S2.2), in order:
//! 1. the environment (`YB_LIBFIDO2`, `YB_LIBPCSCLITE`: a full path),
//!    ignored in secure-execution mode;
//! 2. the path recorded at build time (`build.rs`, S2.3);
//! 3. the library's soname, through the dynamic loader's usual search;
//! 4. on macOS, Homebrew's and MacPorts' directories.
//!
//! The first that opens and has every symbol is used (invariant 0032).

#[cfg(unix)]
use std::ffi::OsString;
use std::fmt;
#[cfg(unix)]
use std::path::PathBuf;

// The loader is Unix only: on Windows nothing is loaded at run time (no
// libfido2, and WinSCard is linked); `LibraryMissing` is on every platform.

/// A C library and where to look for it.
#[cfg(unix)]
pub(crate) struct LibrarySpec {
    /// Its name for people: "libfido2".
    pub name: &'static str,
    /// The environment variable that names it.
    pub env: &'static str,
    /// The path recorded at build time, if any.
    pub recorded: Option<&'static str>,
    /// Its sonames, tried through the dynamic loader's search.
    pub sonames: &'static [&'static str],
    /// Directories the dynamic loader doesn't search but where it is
    /// often installed (macOS: Homebrew, MacPorts).
    pub extra_dirs: &'static [&'static str],
    /// How to install it, for the error.
    pub install: &'static str,
}

/// A library that could not be loaded: where it was looked for, and why
/// each place failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryMissing {
    pub library: &'static str,
    pub env: &'static str,
    /// Each place tried, and what went wrong there.
    pub tried: Vec<(String, String)>,
    pub install: &'static str,
}

impl LibraryMissing {
    /// How to make it loadable: install it, or name it.
    pub fn remedy(&self) -> String {
        format!("{}; or set {} to its full path", self.install, self.env)
    }

    /// The places tried, each with what went wrong there.
    pub fn tried(&self) -> String {
        self.tried
            .iter()
            .map(|(place, why)| format!("{place}: {why}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl fmt::Display for LibraryMissing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} could not be loaded (tried {}); {}",
            self.library,
            self.tried(),
            self.remedy()
        )
    }
}

impl std::error::Error for LibraryMissing {}

/// A place to look for a library: a path, or a name for the dynamic
/// loader to find.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Candidate {
    Environment(OsString),
    Recorded(PathBuf),
    Soname(&'static str),
    Directory(PathBuf),
}

#[cfg(unix)]
impl Candidate {
    fn target(&self) -> OsString {
        match self {
            Self::Environment(path) => path.clone(),
            Self::Recorded(path) | Self::Directory(path) => path.clone().into_os_string(),
            Self::Soname(name) => OsString::from(name),
        }
    }

    fn describe(&self, spec: &LibrarySpec) -> String {
        match self {
            Self::Environment(path) => format!("{} ({})", path.to_string_lossy(), spec.env),
            Self::Recorded(path) => format!("{} (recorded at build time)", path.display()),
            Self::Soname(name) => (*name).to_owned(),
            Self::Directory(path) => path.display().to_string(),
        }
    }
}

/// Where to look, in order (S2.2): `env` is the environment variable's
/// value, ignored when `secure`.
#[cfg(unix)]
pub(crate) fn candidates(
    spec: &LibrarySpec,
    env: Option<OsString>,
    secure: bool,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    if let Some(path) = env.filter(|p| !p.is_empty() && !secure) {
        out.push(Candidate::Environment(path));
    }
    if let Some(path) = spec.recorded {
        out.push(Candidate::Recorded(PathBuf::from(path)));
    }
    for soname in spec.sonames {
        out.push(Candidate::Soname(soname));
    }
    for dir in spec.extra_dirs {
        for soname in spec.sonames {
            out.push(Candidate::Directory(PathBuf::from(dir).join(soname)));
        }
    }
    out
}

/// The variable that makes a test build look only where the environment
/// says (spec 0066 S2.5): a stand-in for a build that recorded no path, on
/// a system without the library.  Test builds only (invariant 0012).
#[cfg(feature = "test-fixture")]
pub const ENV_ONLY_ENV: &str = "YB_TEST_LIBRARY_ENV_ONLY";

/// `candidates`, reduced to the environment's when `env_only` (the value
/// of `YB_TEST_LIBRARY_ENV_ONLY`) is set, in a test build; as they are in
/// any other build (invariant 0012).
#[cfg(unix)]
pub(crate) fn restrict_for_tests(
    candidates: Vec<Candidate>,
    env_only: Option<OsString>,
) -> Vec<Candidate> {
    #[cfg(feature = "test-fixture")]
    if env_only.is_some() {
        let mut candidates = candidates;
        candidates.retain(|c| matches!(c, Candidate::Environment(_)));
        return candidates;
    }
    #[cfg(not(feature = "test-fixture"))]
    let _ = env_only;
    candidates
}

/// Secure-execution mode (setuid, setgid, capabilities): the environment
/// isn't trusted, as glibc ignores `LD_LIBRARY_PATH` then.
#[cfg(unix)]
pub(crate) fn secure_execution() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: getauxval only reads the process's auxiliary vector.
        unsafe { libc::getauxval(libc::AT_SECURE) != 0 }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        // SAFETY: issetugid has no preconditions.
        unsafe { libc::issetugid() != 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Open the first candidate that loads and that `resolve` accepts (it
/// looks up every symbol, and names the first missing one).
#[cfg(unix)]
pub(crate) fn load<T>(
    spec: &LibrarySpec,
    candidates: &[Candidate],
    resolve: impl Fn(&libloading::Library) -> Result<T, String>,
) -> Result<(libloading::Library, T), LibraryMissing> {
    let mut tried = Vec::new();
    for candidate in candidates {
        // SAFETY: loading a library runs its initializers; these are the
        // libraries yb names (libfido2, libpcsclite), from the places it
        // documents.
        let library = match unsafe { libloading::Library::new(candidate.target()) } {
            Ok(library) => library,
            Err(e) => {
                tried.push((candidate.describe(spec), short_reason(&e)));
                continue;
            }
        };
        match resolve(&library) {
            Ok(table) => return Ok((library, table)),
            Err(why) => tried.push((candidate.describe(spec), why)),
        }
    }
    Err(LibraryMissing {
        library: spec.name,
        env: spec.env,
        tried,
        install: spec.install,
    })
}

/// The loader's reason, without the path it repeats.
#[cfg(unix)]
fn short_reason(e: &libloading::Error) -> String {
    let text = e.to_string();
    match text.rsplit_once(": ") {
        Some((_, reason)) if !reason.is_empty() => reason.to_owned(),
        _ => text,
    }
}

/// Declare the functions (and data) of a library loaded at run time.
/// Generates a table of pointers, `load()` (which opens the library once,
/// and keeps the outcome), `loaded()`, and one wrapper per function with
/// the C function's name and signature, which calls through the table.
/// A wrapper called before a successful load evaluates `$missing`.
#[cfg(unix)]
macro_rules! dynamic_library {
    (
        spec: $spec:expr;
        if_missing: $missing:expr;
        functions {
            $( fn $name:ident ( $( $arg:ident : $ty:ty ),* $(,)? ) $( -> $ret:ty )? ; )*
        }
        $( statics { $( $sname:ident : $sty:ty ; )* } )?
    ) => {
        #[allow(non_snake_case)]
        pub(crate) struct Table {
            $( $name: unsafe extern "C" fn( $( $ty ),* ) $( -> $ret )?, )*
            $( $( $sname: *const $sty, )* )?
        }

        // SAFETY: the table holds function pointers and the addresses of
        // the library's read-only data, valid for the life of the process
        // (the library is never closed).
        unsafe impl Send for Table {}
        unsafe impl Sync for Table {}

        static LOADED: std::sync::OnceLock<
            Result<(libloading::Library, Table), $crate::sys::LibraryMissing>,
        > = std::sync::OnceLock::new();

        fn resolve(library: &libloading::Library) -> Result<Table, String> {
            // SAFETY: each symbol is looked up with the type its C header
            // gives it.
            unsafe {
                Ok(Table {
                    $( $name: *library
                        .get(concat!(stringify!($name), "\0").as_bytes())
                        .map_err(|_| format!("lacks {}", stringify!($name)))?, )*
                    $( $( $sname: *library
                        .get::<*const $sty>(concat!(stringify!($sname), "\0").as_bytes())
                        .map_err(|_| format!("lacks {}", stringify!($sname)))?, )* )?
                })
            }
        }

        /// Open the library, the first time; later calls give the same
        /// outcome.
        pub(crate) fn load() -> Result<&'static Table, &'static $crate::sys::LibraryMissing> {
            let spec = &$spec;
            LOADED
                .get_or_init(|| {
                    let env = std::env::var_os(spec.env);
                    let candidates = $crate::sys::candidates(
                        spec,
                        env,
                        $crate::sys::secure_execution(),
                    );
                    let candidates = $crate::sys::restrict_for_tests(
                        candidates,
                        std::env::var_os("YB_TEST_LIBRARY_ENV_ONLY"),
                    );
                    $crate::sys::load(spec, &candidates, resolve)
                })
                .as_ref()
                .map(|(_, table)| table)
        }

        /// The table, if the library was loaded.
        #[allow(dead_code)]
        pub(crate) fn loaded() -> Option<&'static Table> {
            LOADED.get().and_then(|r| r.as_ref().ok()).map(|(_, table)| table)
        }

        $(
            #[allow(non_snake_case, clippy::missing_safety_doc, clippy::too_many_arguments)]
            #[inline]
            pub unsafe fn $name( $( $arg: $ty ),* ) $( -> $ret )? {
                match load() {
                    // SAFETY: the caller upholds the C function's contract.
                    Ok(table) => unsafe { (table.$name)( $( $arg ),* ) },
                    Err(_) => $missing,
                }
            }
        )*
    };
}

#[cfg(unix)]
pub(crate) use dynamic_library;

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const SPEC: LibrarySpec = LibrarySpec {
        name: "libexample",
        env: "YB_LIBEXAMPLE",
        recorded: Some("/recorded/libexample.so.1"),
        sonames: &["libexample.so.1"],
        extra_dirs: &["/opt/homebrew/lib"],
        install: "install it",
    };

    /// Invariant 0012: only a test build looks only where the environment
    /// says; any other build ignores `YB_TEST_LIBRARY_ENV_ONLY`.
    #[test]
    fn env_only_follows_the_feature() {
        let all = candidates(&SPEC, Some("/env/libexample.so.1".into()), false);
        let got = restrict_for_tests(all.clone(), Some("1".into()));
        let expected = if cfg!(feature = "test-fixture") {
            all[..1].to_vec()
        } else {
            all.clone()
        };
        assert_eq!(got, expected);
        assert_eq!(restrict_for_tests(all.clone(), None), all);
    }

    #[test]
    fn the_environment_comes_first_then_the_recorded_path_then_the_soname() {
        assert_eq!(
            candidates(&SPEC, Some("/env/libexample.so.1".into()), false),
            [
                Candidate::Environment("/env/libexample.so.1".into()),
                Candidate::Recorded("/recorded/libexample.so.1".into()),
                Candidate::Soname("libexample.so.1"),
                Candidate::Directory("/opt/homebrew/lib/libexample.so.1".into()),
            ]
        );
    }

    #[test]
    fn the_environment_is_ignored_in_secure_execution_mode() {
        let found = candidates(&SPEC, Some("/env/libexample.so.1".into()), true);
        assert!(!found.iter().any(|c| matches!(c, Candidate::Environment(_))));
        assert_eq!(
            found[0],
            Candidate::Recorded("/recorded/libexample.so.1".into())
        );
    }

    #[test]
    fn an_empty_variable_is_no_path() {
        let found = candidates(&SPEC, Some("".into()), false);
        assert_eq!(
            found[0],
            Candidate::Recorded("/recorded/libexample.so.1".into())
        );
    }

    #[test]
    fn nothing_found_lists_every_place_tried() {
        let dir = std::env::temp_dir().join(format!("yb-sys-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let not_a_library = dir.join("libexample.so.1");
        std::fs::write(&not_a_library, b"not a library").unwrap();
        let places = [
            Candidate::Environment(not_a_library.clone().into_os_string()),
            Candidate::Recorded(dir.join("absent.so.1")),
        ];
        let e = load(&SPEC, &places, |_| Ok(())).unwrap_err();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(e.library, "libexample");
        assert_eq!(e.tried.len(), 2);
        assert!(e.tried[0].0.contains("YB_LIBEXAMPLE"), "{e}");
        assert!(e.tried[1].0.contains("recorded at build time"), "{e}");
        assert!(
            e.to_string().contains("set YB_LIBEXAMPLE to its full path"),
            "{e}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_library_lacking_a_symbol_is_skipped() {
        // libc is loadable everywhere yb runs; it lacks the symbol asked.
        #[cfg(target_os = "linux")]
        let libc = "libc.so.6";
        #[cfg(target_os = "macos")]
        let libc = "/usr/lib/libSystem.B.dylib";
        let places = [Candidate::Soname(libc), Candidate::Soname(libc)];
        let calls = std::cell::Cell::new(0);
        let e = load(&SPEC, &places, |library| {
            calls.set(calls.get() + 1);
            // SAFETY: only looked up, never called.
            unsafe { library.get::<unsafe extern "C" fn()>(b"yb_no_such_symbol\0") }
                .map(|_| ())
                .map_err(|_| "lacks yb_no_such_symbol".to_owned())
        })
        .unwrap_err();
        assert_eq!(calls.get(), 2, "every candidate is tried");
        assert_eq!(e.tried[1].1, "lacks yb_no_such_symbol");
    }
}
