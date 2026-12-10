//! Fallback raw-argv prescan derived from [`CliArgs::command`] for pre-start interrupts and
//! `clap` parse errors so `--format json` and subcommand attribution stay accurate.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::iter::Peekable;
use std::slice::Iter;

use clap::{CommandFactory as _, ValueEnum as _};

use crate::report::{CommandName, OutputFormat};

use super::args::{CliArgs, CliOutputFormat, LONG_FORMAT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ArgPrescan {
    pub(super) format: OutputFormat,
    pub(super) command: Option<CommandName>,
}

/// Scans `raw_args` using root flag metadata derived from [`CliArgs::command`].
///
/// Before a subcommand token is seen, only root flags (`--format` and root boolean flags such as
/// `-q`/`-v`/`-h`/`-V`) can validly precede a subcommand. Any unknown or subcommand-only flag,
/// invalid `--format` value, or non-UTF-8 token before the subcommand means `clap` fails at the
/// root (`command = None`), while scanning continues for `--format` until `--`.
pub(super) fn prescan_args(raw_args: &[OsString]) -> ArgPrescan {
    let mut root = CliArgs::command();
    root.build();
    let root_bools = RootBoolFlags::from_root(&root);

    let mut format = OutputFormat::Plain;
    let mut command = None;
    let mut subcommand_resolved = false;
    let mut iter = raw_args.get(1..).unwrap_or_default().iter().peekable();

    while let Some(token) = iter.next() {
        if token.as_encoded_bytes() == b"--" {
            break;
        }
        let Some(text) = token.to_str() else {
            subcommand_resolved = true;
            continue;
        };
        if let Some(long_rest) = text.strip_prefix("--") {
            handle_long_flag(
                long_rest,
                &mut iter,
                &root_bools,
                &mut format,
                &mut subcommand_resolved,
            );
            continue;
        }
        if is_flag_like(token) {
            if !subcommand_resolved && !is_root_short_cluster(text, &root_bools.shorts) {
                subcommand_resolved = true;
            }
            continue;
        }
        if !subcommand_resolved {
            subcommand_resolved = true;
            command = CommandName::parse(text);
        }
    }

    ArgPrescan { format, command }
}

struct RootBoolFlags {
    longs: BTreeSet<String>,
    shorts: BTreeSet<char>,
}

impl RootBoolFlags {
    fn from_root(command: &clap::Command) -> Self {
        let mut longs = BTreeSet::new();
        let mut shorts = BTreeSet::new();
        for arg in command.get_arguments() {
            if arg.get_long() == Some(LONG_FORMAT) {
                continue;
            }
            debug_assert!(
                !arg.get_action().takes_values(),
                "prescan assumes `{LONG_FORMAT}` is the only value-taking root flag"
            );
            if let Some(names) = arg.get_long_and_visible_aliases() {
                longs.extend(names.into_iter().map(str::to_owned));
            }
            if let Some(chars) = arg.get_short_and_visible_aliases() {
                shorts.extend(chars);
            }
        }
        Self { longs, shorts }
    }
}

fn handle_long_flag(
    long_rest: &str,
    iter: &mut Peekable<Iter<'_, OsString>>,
    root_bools: &RootBoolFlags,
    format: &mut OutputFormat,
    subcommand_resolved: &mut bool,
) {
    if let Some((name, value)) = long_rest.split_once('=') {
        if name == LONG_FORMAT {
            match parse_format_token(value) {
                Some(parsed) => *format = parsed,
                None => *subcommand_resolved = true,
            }
        } else if !*subcommand_resolved {
            *subcommand_resolved = true;
        }
        return;
    }
    if long_rest == LONG_FORMAT {
        let parsed = if iter.peek().is_some_and(|next| !is_flag_like(next)) {
            iter.next()
                .and_then(|next| next.to_str())
                .and_then(parse_format_token)
        } else {
            None
        };
        match parsed {
            Some(parsed_format) => *format = parsed_format,
            None => *subcommand_resolved = true,
        }
        return;
    }
    if !*subcommand_resolved && !root_bools.longs.contains(long_rest) {
        *subcommand_resolved = true;
    }
}

fn is_root_short_cluster(token: &str, root_shorts: &BTreeSet<char>) -> bool {
    let Some(cluster) = token.strip_prefix('-') else {
        return false;
    };
    !cluster.is_empty() && cluster.chars().all(|flag| root_shorts.contains(&flag))
}

fn is_flag_like(token: &OsStr) -> bool {
    let bytes = token.as_encoded_bytes();
    bytes.starts_with(b"-") && bytes != b"-"
}

fn parse_format_token(value: &str) -> Option<OutputFormat> {
    CliOutputFormat::from_str(value, false)
        .ok()
        .map(CliOutputFormat::into_report_format)
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt as _;

    use clap::Parser as _;

    use super::*;
    use crate::report::Verb;

    const BIN: &str = "cohabity";
    const FLAG_MANIFEST: &str = "--manifest";
    const FLAG_FORMAT: &str = "--format";
    const CMD_STATUS: &str = "status";

    #[test]
    fn prescan_tracks_last_format_flag_and_stops_at_double_dash() {
        let json_args =
            [BIN, CMD_STATUS, "--format=json", "--", "--format=plain"].map(OsString::from);
        let plain_args =
            [BIN, FLAG_FORMAT, "json", "check", FLAG_FORMAT, "plain"].map(OsString::from);

        let first = prescan_args(&json_args);
        let second = prescan_args(&plain_args);
        assert_eq!(first.format, OutputFormat::Json);
        assert_eq!(first.command, Some(CommandName::Reconcile(Verb::Status)));
        assert_eq!(second.format, OutputFormat::Plain);
        assert_eq!(second.command, Some(CommandName::Reconcile(Verb::Check)));
    }

    #[test]
    fn prescan_does_not_swallow_following_flags_or_double_dash_on_missing_value() {
        let missing_before_format =
            [BIN, CMD_STATUS, FLAG_MANIFEST, FLAG_FORMAT, "json"].map(OsString::from);
        let missing_before_terminator =
            [BIN, CMD_STATUS, FLAG_MANIFEST, "--", "--format=json"].map(OsString::from);

        let first = prescan_args(&missing_before_format);
        let second = prescan_args(&missing_before_terminator);
        assert_eq!(first.format, OutputFormat::Json);
        assert_eq!(second.format, OutputFormat::Plain);
    }

    #[test]
    fn prescan_locks_command_on_first_positional_even_when_invalid_or_non_utf8() {
        let bogus = [BIN, "bogus", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let empty = [BIN, "", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let dash = [BIN, "-", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let non_utf8 = [
            OsString::from(BIN),
            OsString::from_vec(vec![0xff]),
            OsString::from(CMD_STATUS),
            OsString::from(FLAG_FORMAT),
            OsString::from("json"),
        ];

        assert_eq!(prescan_args(&bogus).command, None);
        assert_eq!(prescan_args(&empty).command, None);
        assert_eq!(prescan_args(&dash).command, None);
        assert_eq!(prescan_args(&non_utf8).command, None);
    }

    #[test]
    fn prescan_matches_clap_format_case_sensitivity() {
        let upper_json = [BIN, CMD_STATUS, FLAG_FORMAT, "JSON"].map(OsString::from);
        let json_then_upper_plain =
            [BIN, CMD_STATUS, FLAG_FORMAT, "json", FLAG_FORMAT, "PLAIN"].map(OsString::from);
        let format_ignore_case = CliArgs::command()
            .get_arguments()
            .find(|arg| arg.get_long() == Some(LONG_FORMAT))
            .is_some_and(clap::Arg::is_ignore_case_set);

        assert_eq!(prescan_args(&upper_json).format, OutputFormat::Plain);
        assert_eq!(
            prescan_args(&json_then_upper_plain).format,
            OutputFormat::Json
        );
        assert!(CliArgs::try_parse_from(&upper_json).is_err());
        assert!(!format_ignore_case);
    }

    #[test]
    fn prescan_root_schema_has_format_as_only_value_flag_and_accepts_root_bools() {
        let mut root = CliArgs::command();
        root.build();
        let value_longs: Vec<Option<&str>> = root
            .get_arguments()
            .filter(|arg| arg.get_action().takes_values())
            .map(clap::Arg::get_long)
            .collect();
        let quiet_status = [BIN, "-q", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let verbose_status =
            [BIN, "--verbose", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let expected = ArgPrescan {
            format: OutputFormat::Json,
            command: Some(CommandName::Reconcile(Verb::Status)),
        };

        assert_eq!(value_longs, vec![Some(LONG_FORMAT)]);
        assert_eq!(prescan_args(&quiet_status), expected);
        assert_eq!(prescan_args(&verbose_status), expected);
    }

    #[test]
    fn prescan_clears_command_on_root_flag_errors_while_preserving_json_format() {
        let subcommand_flag_at_root =
            [BIN, "--home", "/tmp/h", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let bad_short_cluster =
            [BIN, "-qk", "app", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let bad_root_format =
            [BIN, FLAG_FORMAT, "bogus", CMD_STATUS, FLAG_FORMAT, "json"].map(OsString::from);
        let missing_root_format =
            [BIN, FLAG_FORMAT, FLAG_FORMAT, "json", CMD_STATUS].map(OsString::from);
        let expected = ArgPrescan {
            format: OutputFormat::Json,
            command: None,
        };

        assert_eq!(prescan_args(&subcommand_flag_at_root), expected);
        assert_eq!(prescan_args(&bad_short_cluster), expected);
        assert_eq!(prescan_args(&bad_root_format), expected);
        assert_eq!(prescan_args(&missing_root_format), expected);
    }
}
