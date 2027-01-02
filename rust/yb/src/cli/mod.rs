// SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

pub mod fetch;
pub mod format;
#[cfg(not(windows))]
pub mod format_pq;
pub mod fsck;
pub mod guided;
pub mod list;
pub mod list_readers;
pub mod management_key;
#[cfg(target_os = "linux")]
pub mod mount;
pub mod new_key;
pub mod picker;
pub mod remove;
pub mod rotate_management_key;
pub mod secret;
pub mod select;
pub mod store;
pub mod text;
pub mod util;
pub mod wizard;

#[cfg(feature = "self-test")]
pub mod self_test;
#[cfg(feature = "self-test")]
mod self_test_jobs;
