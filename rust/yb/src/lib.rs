// SPDX-FileCopyrightText: 2025 - 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

pub mod cli;
pub mod complete;

use clap::{Parser, Subcommand};
use clap_complete::engine::ArgValueCompleter;

use crate::complete::complete_serials;

/// Returns the root clap `Command` for `yb`.  Used by `yb-gen-man`.
pub fn command() -> clap::Command {
    use clap::CommandFactory as _;
    Cli::command()
}

#[derive(Parser, Debug)]
#[command(name = "yb", about = "Secure blob storage on a security key", version)]
pub struct Cli {
    /// Serial number of the security key (a YubiKey's number, an eToken's
    /// printed serial), optionally with its family: yubikey/<serial>,
    /// etoken/<serial>.
    #[arg(short = 's', long = "serial", add = ArgValueCompleter::new(complete_serials))]
    pub serial: Option<String>,

    /// PC/SC reader name (legacy; prefer --serial).
    #[arg(short = 'r', long = "reader")]
    pub reader: Option<String>,

    /// Suppress informational output.
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Read the PIN from the first line of standard input; a payload read
    /// from standard input (yb store) follows it.
    #[arg(long = "pin-stdin")]
    pub pin_stdin: bool,

    /// Enable debug output.
    #[arg(long = "debug")]
    pub debug: bool,

    /// Allow insecure default credentials (not recommended).
    #[arg(long = "allow-defaults")]
    pub allow_defaults: bool,

    /// Try the FIDO2 PIN even with 3 attempts or fewer left: a blocked FIDO2
    /// PIN cannot be unblocked.
    #[arg(long = "allow-low-pin-attempts")]
    pub allow_low_pin_attempts: bool,

    /// Try an eToken's management key even with 3 tries or fewer left:
    /// 16 failures block it for good, but a success resets the counter.
    #[arg(long = "allow-low-management-key-attempts")]
    pub allow_low_management_key_attempts: bool,

    /// Removed in yb 0.7: refused with a message naming its replacement.
    #[arg(long = "pin", hide = true)]
    pub pin_removed: Option<String>,

    /// Removed in yb 0.7: refused with a message naming its replacement.
    #[arg(short = 'k', long = "key", hide = true)]
    pub key_removed: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Create an empty store (on Windows, a legacy store for now).
    Format(cli::format::FormatArgs),
    /// Store a blob on the security key.
    Store(cli::store::StoreArgs),
    /// Retrieve one or more blobs.
    Fetch(cli::fetch::FetchArgs),
    /// List blobs (alias: ls).
    #[command(alias = "ls")]
    List(cli::list::ListArgs),
    /// Remove a blob (alias: rm).
    #[command(alias = "rm")]
    Remove(cli::remove::RemoveArgs),
    /// Filesystem check — dump store metadata.
    Fsck(cli::fsck::FsckArgs),
    /// Replace the management key with a random one, kept on the security key
    /// and unlocked by the PIN (legacy stores; the store is kept).
    RotateManagementKey(cli::rotate_management_key::RotateManagementKeyArgs),
    /// The management key of a store (not a legacy one) (`set`: after changing it
    /// with ykman).
    ManagementKey(cli::management_key::ManagementKeyArgs),
    /// Show the store as a directory, until Ctrl-C (Linux).
    #[cfg(target_os = "linux")]
    Mount(cli::mount::MountArgs),
    /// List PC/SC readers.
    ListReaders(cli::list_readers::ListReadersArgs),
    /// Interactively select a security key and print its serial number.
    Select(cli::select::SelectArgs),
    /// Run a destructive end-to-end self-test on real hardware.
    #[cfg(feature = "self-test")]
    SelfTest(cli::self_test::SelfTestArgs),
}
