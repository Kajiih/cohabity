//! Declarative `clap` command definitions, shared flag constants, and domain value parsers.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::builder::{OsStringValueParser, TypedValueParser as _, ValueParser};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};

use crate::domain::{GroupName, StateKey, validate_rfc6901_pointer};
use crate::engine::SelectorInput;
use crate::locate::HostArgs;
use crate::report::{CommandName, OutputFormat, Verb, Verbosity};

pub(super) const LONG_HOME: &str = "home";
pub(super) const LONG_MANIFEST: &str = "manifest";
pub(super) const LONG_STATE_DIR: &str = "state-dir";
pub(super) const LONG_FORMAT: &str = "format";
pub(super) const SHORT_KEY: char = 'k';

/// Top-level `cohabity` command-line argument structure.
#[derive(Debug, Parser)]
#[command(name = env!("CARGO_PKG_NAME"), bin_name = env!("CARGO_PKG_NAME"), version, about)]
pub(super) struct CliArgs {
    #[command(flatten)]
    pub(super) global: GlobalFlags,
    #[command(subcommand)]
    pub(super) command: Option<CliSubcommand>,
}

/// Global flags accepted before or after any subcommand.
#[derive(Debug, Args)]
pub(super) struct GlobalFlags {
    /// Output format (`plain` or `json`).
    #[arg(
        long = LONG_FORMAT,
        global = true,
        overrides_with = "format",
        value_enum,
        default_value_t = CliOutputFormat::Plain,
        help_heading = "Global options"
    )]
    pub(super) format: CliOutputFormat,
    /// Suppress routine plain-text chatter (never alters JSON, errors, or exit codes).
    #[arg(
        short = 'q',
        long,
        global = true,
        conflicts_with = "verbose",
        help_heading = "Global options"
    )]
    quiet: bool,
    /// Include clean and housekeeping entries in plain-text output (never alters JSON or exit codes).
    #[arg(
        short = 'v',
        long,
        global = true,
        conflicts_with = "quiet",
        help_heading = "Global options"
    )]
    verbose: bool,
}

impl GlobalFlags {
    pub(super) const fn verbosity(&self) -> Verbosity {
        if self.quiet {
            Verbosity::Quiet
        } else if self.verbose {
            Verbosity::Verbose
        } else {
            Verbosity::Normal
        }
    }
}

/// CLI value enum for `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliOutputFormat {
    Plain,
    Json,
}

impl CliOutputFormat {
    pub(super) const fn into_report_format(self) -> OutputFormat {
        match self {
            Self::Plain => OutputFormat::Plain,
            Self::Json => OutputFormat::Json,
        }
    }
}

/// Top-level `cohabity` subcommands.
#[derive(Debug, Subcommand)]
pub(super) enum CliSubcommand {
    /// Inspect managed targets without mutating disk state (`exit 0` even on drift).
    #[command(name = Verb::Status.as_str())]
    Status(InspectArgs),
    /// Show forward patches and 3-way conflicts (`exit 0` clean, `3` pending writes, `1` drift).
    #[command(name = Verb::Diff.as_str())]
    Diff(InspectArgs),
    /// Preflight managed targets silently when safe (`exit 0` clean/pending, `1` drift).
    #[command(name = Verb::Check.as_str())]
    Check(InspectArgs),
    /// Converge clean updates and create missing targets (`exit 1` on any drift).
    #[command(name = Verb::Apply.as_str())]
    Apply(ApplyArgs),
    /// Explicitly discard drift (writing `0600` backups first) for `--all` or explicit selectors.
    #[command(name = Verb::Reset.as_str())]
    Reset(ResetArgs),
    /// Record or clear host-local pinned drift ignores for explicit selectors (no `--all`).
    #[command(name = Verb::Ignore.as_str())]
    Ignore(IgnoreArgs),
    /// Inspect resolved host paths and readiness state in `O(1)` without locking or creating directories.
    #[command(name = CommandName::Info.as_str())]
    Info {
        #[command(flatten)]
        host: CliHostArgs,
    },
    /// Validate manifest schema, collisions, and desired sources offline without touching `$HOME`.
    #[command(name = CommandName::Validate.as_str())]
    Validate {
        /// Explicit path to `manifest.json`.
        #[arg(long = LONG_MANIFEST, value_name = "PATH", value_parser = raw_path_parser())]
        manifest: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub(super) struct InspectArgs {
    #[command(flatten)]
    pub(super) host: CliHostArgs,
    #[command(flatten)]
    pub(super) selectors: SelectorArgs,
}

#[derive(Debug, Args)]
pub(super) struct ApplyArgs {
    /// Plan convergence without acquiring locks or writing files.
    #[arg(short = 'n', long)]
    pub(super) dry_run: bool,
    #[command(flatten)]
    pub(super) host: CliHostArgs,
    #[command(flatten)]
    pub(super) selectors: SelectorArgs,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("reset_scope")
        .required(true)
        .multiple(true)
        .args(["all", "keys", "groups", "paths"]),
))]
pub(super) struct ResetArgs {
    /// Plan reset without acquiring locks or writing files.
    #[arg(short = 'n', long)]
    pub(super) dry_run: bool,
    /// Reset every managed target and retired baseline.
    #[arg(short = 'a', long, conflicts_with_all = ["keys", "groups", "paths"])]
    pub(super) all: bool,
    #[command(flatten)]
    pub(super) host: CliHostArgs,
    #[command(flatten)]
    pub(super) selectors: SelectorArgs,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("ignore_scope")
        .required(true)
        .multiple(true)
        .args(["keys", "groups", "paths"]),
))]
pub(super) struct IgnoreArgs {
    /// Plan baseline ignore changes without acquiring locks or writing files.
    #[arg(short = 'n', long)]
    pub(super) dry_run: bool,
    /// Remove stored ignores matching `-p` (or all stored ignores) without touching target files.
    #[arg(long)]
    pub(super) clear: bool,
    /// Limit ignoring or clearing to specific RFC 6901 pointer(s) (repeatable).
    #[arg(short = 'p', long = "pointer", value_name = "POINTER", value_parser = parse_pointer)]
    pub(super) pointers: Vec<String>,
    #[command(flatten)]
    pub(super) host: CliHostArgs,
    #[command(flatten)]
    pub(super) selectors: SelectorArgs,
}

#[derive(Debug, Default, Args)]
pub(super) struct CliHostArgs {
    /// Target user home directory (defaults to environment `HOME`).
    #[arg(long = LONG_HOME, value_name = "DIR", value_parser = raw_path_parser(), help_heading = "Host options")]
    pub(super) home: Option<PathBuf>,
    /// Explicit path to `manifest.json`.
    #[arg(long = LONG_MANIFEST, value_name = "PATH", value_parser = raw_path_parser(), help_heading = "Host options")]
    pub(super) manifest: Option<PathBuf>,
    /// Explicit private baseline state directory (absolute or home-relative).
    #[arg(long = LONG_STATE_DIR, value_name = "DIR", value_parser = raw_path_parser(), help_heading = "Host options")]
    pub(super) state_dir: Option<PathBuf>,
}

impl CliHostArgs {
    pub(super) fn to_host_args(&self) -> HostArgs {
        HostArgs {
            home: self.home.clone(),
            manifest: self.manifest.clone(),
            state_dir: self.state_dir.clone(),
        }
    }
}

#[derive(Debug, Default, Args)]
pub(super) struct SelectorArgs {
    /// Select target(s) by manifest `stateKey` (repeatable).
    #[arg(short = SHORT_KEY, long = "key", value_name = "KEY", value_parser = parse_state_key)]
    keys: Vec<StateKey>,
    /// Select target(s) by manifest `group` (repeatable).
    #[arg(short = 'g', long = "group", value_name = "GROUP", value_parser = parse_group_name)]
    groups: Vec<GroupName>,
    /// Select target(s) by cwd-relative or absolute path under `--home` (trailing `/` selects descendants).
    #[arg(value_name = "PATH", value_parser = non_empty_os_string_parser())]
    paths: Vec<OsString>,
}

impl SelectorArgs {
    pub(super) const fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.groups.is_empty() && self.paths.is_empty()
    }

    pub(super) fn into_selector_inputs(self) -> Vec<SelectorInput> {
        let mut inputs = Vec::with_capacity(self.keys.len() + self.groups.len() + self.paths.len());
        inputs.extend(self.keys.into_iter().map(SelectorInput::Key));
        inputs.extend(self.groups.into_iter().map(SelectorInput::Group));
        inputs.extend(self.paths.into_iter().map(SelectorInput::Path));
        inputs
    }
}

fn raw_path_parser() -> ValueParser {
    ValueParser::new(OsStringValueParser::new().map(PathBuf::from))
}

fn non_empty_os_string_parser() -> ValueParser {
    ValueParser::new(OsStringValueParser::new().try_map(|raw| {
        if raw.is_empty() {
            return Err("target selector path must not be empty");
        }
        Ok(raw)
    }))
}

fn parse_state_key(raw: &str) -> Result<StateKey, String> {
    StateKey::parse(raw).map_err(|error| error.to_string())
}

fn parse_group_name(raw: &str) -> Result<GroupName, String> {
    GroupName::parse(raw).map_err(|error| error.to_string())
}

fn parse_pointer(raw: &str) -> Result<String, String> {
    validate_rfc6901_pointer(raw).map_err(|error| error.to_string())?;
    Ok(raw.to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use clap::CommandFactory as _;

    use super::*;

    const BIN: &str = "cohabity";
    const FLAG_HOME: &str = "--home";
    const FLAG_MANIFEST: &str = "--manifest";
    const FLAG_STATE_DIR: &str = "--state-dir";
    const FLAG_FORMAT: &str = "--format";
    const FLAG_KEY_SHORT: &str = "-k";
    const CMD_STATUS: &str = "status";
    const CMD_RESET: &str = "reset";

    #[test]
    fn validate_rejects_home_and_state_dir_at_parse_time() {
        let with_home = CliArgs::try_parse_from([BIN, "validate", FLAG_HOME, "/tmp/h"]);
        let with_state = CliArgs::try_parse_from([BIN, "validate", FLAG_STATE_DIR, "/tmp/s"]);
        let valid = CliArgs::try_parse_from([BIN, "validate", FLAG_MANIFEST, "/tmp/m.json"]);

        assert!(with_home.is_err());
        assert!(with_state.is_err());
        assert!(valid.is_ok());
    }

    #[test]
    fn reset_arg_group_requires_all_xor_selectors() {
        let bare = CliArgs::try_parse_from([BIN, CMD_RESET]);
        let both = CliArgs::try_parse_from([BIN, CMD_RESET, "--all", FLAG_KEY_SHORT, "app"]);
        let all_only = CliArgs::try_parse_from([BIN, CMD_RESET, "--all"]);
        let keyed =
            CliArgs::try_parse_from([BIN, CMD_RESET, FLAG_KEY_SHORT, "app", "-g", "editors"]);

        assert!(bare.is_err());
        assert!(both.is_err());
        assert!(all_only.is_ok());
        assert!(keyed.is_ok());
    }

    #[test]
    fn ignore_requires_explicit_selectors_rejects_all_and_validates_pointers() {
        let bare = CliArgs::try_parse_from([BIN, "ignore"]);
        let with_all = CliArgs::try_parse_from([BIN, "ignore", "--all"]);
        let bad_pointer =
            CliArgs::try_parse_from([BIN, "ignore", FLAG_KEY_SHORT, "app", "-p", "no-slash"]);
        let valid = CliArgs::try_parse_from([
            BIN,
            "ignore",
            "--clear",
            FLAG_KEY_SHORT,
            "app",
            "-p",
            "/allow",
        ]);

        assert!(bare.is_err());
        assert!(with_all.is_err());
        assert!(bad_pointer.is_err());
        assert!(valid.is_ok());
    }

    #[test]
    fn duplicate_format_flag_keeps_last_value() {
        let parsed =
            CliArgs::try_parse_from([BIN, FLAG_FORMAT, "plain", CMD_STATUS, FLAG_FORMAT, "json"])
                .unwrap();
        assert_eq!(parsed.global.format, CliOutputFormat::Json);
    }

    #[test]
    fn clap_subcommands_round_trip_through_command_name() {
        let command = CliArgs::command();
        let clap_names: BTreeSet<&str> = command
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        let expected_names: BTreeSet<&str> = CommandName::ALL
            .into_iter()
            .map(CommandName::as_str)
            .collect();

        assert_eq!(clap_names, expected_names);
        assert_eq!(
            clap_names
                .iter()
                .filter_map(|name| CommandName::parse(name).map(CommandName::as_str))
                .collect::<BTreeSet<_>>(),
            expected_names
        );
    }

    #[test]
    fn quiet_and_verbose_conflict() {
        let both = CliArgs::try_parse_from([BIN, CMD_STATUS, "-q", "-v"]);
        let empty_home = CliArgs::try_parse_from([BIN, CMD_STATUS, FLAG_HOME, ""]);
        let empty_manifest = CliArgs::try_parse_from([BIN, "validate", FLAG_MANIFEST, ""]);
        let empty_state = CliArgs::try_parse_from([BIN, CMD_STATUS, FLAG_STATE_DIR, ""]);

        assert!(both.is_err());
        assert!(empty_home.is_ok());
        assert!(empty_manifest.is_ok());
        assert!(empty_state.is_ok());
    }
}
