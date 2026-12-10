//! Command-line argument parsing, XDG discovery, and EPIPE-safe dispatch.

architecture_component!(Cli);

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::domain::{
    Cancel, ExitCode, NeverCancel, StateDirPath, normalize_lexical_absolute,
    normalize_lexical_relative_dir, normalize_target_selector,
};
use crate::engine::{self, EngineError};
use crate::plan::{CommandKind, NonEmptyRelPaths, PlanCommand, PlanRequest, ResetScope};
use crate::report::{OutputFormat, StreamTarget, emit_fatal_error, emit_report, write_stream};

const APP_SUBDIR: &str = "cohabity";
const DEFAULT_CONFIG_REL: &str = ".config";
const DEFAULT_STATE_REL: &str = ".local/state";
const MANIFEST_FILENAME: &str = "manifest.json";
const INTERRUPTED_EXIT_CODE: u8 = 130;

/// Runs the `cohabity` CLI from `args` (`args[0]` is the program name) and returns a process exit code.
#[must_use]
pub fn run_from_args<I, T>(args: I) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    run_with_cancel(args, &NeverCancel)
}

/// Runs the `cohabity` CLI from `args` (`args[0]` is the program name), polling `should_interrupt`
/// on long-running operations so host bindings (such as Python `SIGINT`) can cancel cleanly.
#[must_use]
pub fn run_from_args_with_interrupt<I, T, F>(args: I, should_interrupt: F) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
    F: Fn() -> bool,
{
    let cancel = LatchedCancel::new(should_interrupt);
    run_with_cancel(args, &cancel)
}

fn run_with_cancel<I, T>(args: I, cancel: &dyn Cancel) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    if cancel.is_cancelled() {
        return INTERRUPTED_EXIT_CODE;
    }

    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let parsed = match CliArgs::try_parse_from(&raw_args) {
        Ok(args) => args,
        Err(error) => return emit_clap_error(&error),
    };

    let Some(subcommand) = parsed.command else {
        return emit_root_help();
    };

    let format = parsed.global.format.into_report_format();
    let command_kind = subcommand.kind();
    let env = EnvConfig::from_env();

    dispatch_command(
        &parsed.global,
        subcommand,
        &env,
        format,
        command_kind,
        cancel,
    )
}

struct LatchedCancel<F> {
    poll: F,
    latched: AtomicBool,
}

impl<F: Fn() -> bool> LatchedCancel<F> {
    const fn new(poll: F) -> Self {
        Self {
            poll,
            latched: AtomicBool::new(false),
        }
    }
}

impl<F: Fn() -> bool> Cancel for LatchedCancel<F> {
    fn is_cancelled(&self) -> bool {
        if self.latched.load(Ordering::Relaxed) {
            return true;
        }
        if (self.poll)() {
            self.latched.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }
}

fn emit_root_help() -> u8 {
    let mut command = <CliArgs as clap::CommandFactory>::command();
    let rendered = command.render_help().to_string();
    write_stream(StreamTarget::Stdout, &rendered, ExitCode::Clean).as_u8()
}

fn emit_clap_error(error: &clap::Error) -> u8 {
    let target = if error.use_stderr() {
        StreamTarget::Stderr
    } else {
        StreamTarget::Stdout
    };
    let success_exit = match error.exit_code() {
        0 => ExitCode::Clean,
        1 => ExitCode::Drift,
        _ => ExitCode::Fatal,
    };
    write_stream(target, &error.to_string(), success_exit).as_u8()
}

#[derive(Debug, Parser)]
#[command(name = env!("CARGO_PKG_NAME"), bin_name = env!("CARGO_PKG_NAME"), version, about)]
struct CliArgs {
    #[command(flatten)]
    global: GlobalFlags,
    #[command(subcommand)]
    command: Option<CliSubcommand>,
}

#[derive(Debug, Args)]
struct GlobalFlags {
    /// Target user home directory (defaults to environment `HOME`).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    /// Explicit path to `manifest.json`.
    #[arg(long, global = true, value_name = "PATH")]
    manifest: Option<PathBuf>,
    /// Explicit private baseline state directory.
    #[arg(long, global = true, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Output format (`plain` or `json`).
    #[arg(long, global = true, value_enum, default_value_t = CliOutputFormat::Plain)]
    format: CliOutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliOutputFormat {
    Plain,
    Json,
}

impl CliOutputFormat {
    const fn into_report_format(self) -> OutputFormat {
        match self {
            Self::Plain => OutputFormat::Plain,
            Self::Json => OutputFormat::Json,
        }
    }
}

#[derive(Debug, Subcommand)]
enum CliSubcommand {
    /// Inspect managed targets without mutating disk state (`exit 0` even on drift).
    Status,
    /// Preflight all managed targets cleanly (`exit 1` on any drift).
    Check,
    /// Converge clean updates and create missing targets (`exit 1` on any drift).
    Apply {
        /// Plan convergence without acquiring locks or writing files.
        #[arg(short = 'n', long)]
        dry_run: bool,
    },
    /// Explicitly discard drift (writing `0600` backups first) for `--all` or `<target>...`.
    Reset {
        /// Plan reset without acquiring locks or writing files.
        #[arg(short = 'n', long)]
        dry_run: bool,
        /// Reset every drifted target in the manifest.
        #[arg(short = 'a', long)]
        all: bool,
        /// Specific relative, `~/...`, or `--home`-contained target paths to reset.
        targets: Vec<String>,
    },
}

impl CliSubcommand {
    const fn kind(&self) -> CommandKind {
        match self {
            Self::Status => CommandKind::Status,
            Self::Check => CommandKind::Check,
            Self::Apply { .. } => CommandKind::Apply,
            Self::Reset { .. } => CommandKind::Reset,
        }
    }
}

struct EnvConfig {
    home: Option<PathBuf>,
    manifest: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
    xdg_state_home: Option<PathBuf>,
}

impl EnvConfig {
    fn from_env() -> Self {
        Self {
            home: non_empty_path(std::env::var_os("HOME")),
            manifest: non_empty_path(std::env::var_os("COHABITY_MANIFEST")),
            xdg_config_home: absolute_non_empty_path(std::env::var_os("XDG_CONFIG_HOME")),
            xdg_state_home: absolute_non_empty_path(std::env::var_os("XDG_STATE_HOME")),
        }
    }
}

fn dispatch_command(
    global: &GlobalFlags,
    subcommand: CliSubcommand,
    env: &EnvConfig,
    format: OutputFormat,
    command_kind: CommandKind,
    cancel: &dyn Cancel,
) -> u8 {
    let home_dir = match resolve_home_dir(global.home.as_deref(), env) {
        Ok(dir) => dir,
        Err(message) => {
            return emit_fatal_error(format, Some(command_kind), None, None, &message).as_u8();
        }
    };

    let manifest_path = match resolve_manifest_path(global.manifest.as_deref(), env, &home_dir) {
        Ok(path) => path,
        Err(message) => {
            return emit_fatal_error(format, Some(command_kind), Some(&home_dir), None, &message)
                .as_u8();
        }
    };

    let session = match engine::verify_home_and_load_manifest(&home_dir, &manifest_path) {
        Ok(session) => session,
        Err(EngineError::Fatal(message)) => {
            return emit_fatal_error(format, Some(command_kind), Some(&home_dir), None, &message)
                .as_u8();
        }
        Err(EngineError::Interrupted) => return INTERRUPTED_EXIT_CODE,
    };

    let raw_home = session.raw_home().to_path_buf();
    let state_dir = match resolve_state_dir(
        global.state_dir.as_deref(),
        session.manifest().state_dir().map(StateDirPath::as_path),
        env,
        &raw_home,
    ) {
        Ok(dir) => dir,
        Err(message) => {
            return emit_fatal_error(format, Some(command_kind), Some(&raw_home), None, &message)
                .as_u8();
        }
    };

    let plan_command =
        match build_plan_command(subcommand, session.raw_home(), session.canonical_home()) {
            Ok(command) => command,
            Err(message) => {
                return emit_fatal_error(
                    format,
                    Some(command_kind),
                    Some(&raw_home),
                    Some(&state_dir),
                    &message,
                )
                .as_u8();
            }
        };

    let request = PlanRequest {
        command: plan_command,
        home_dir: raw_home.clone(),
        state_dir: state_dir.clone(),
    };

    match engine::execute(&session, &request, cancel) {
        Ok(report) => emit_report(&report, format).as_u8(),
        Err(EngineError::Interrupted) => INTERRUPTED_EXIT_CODE,
        Err(EngineError::Fatal(message)) => emit_fatal_error(
            format,
            Some(command_kind),
            Some(&raw_home),
            Some(&state_dir),
            &message,
        )
        .as_u8(),
    }
}

fn build_plan_command(
    subcommand: CliSubcommand,
    raw_home: &Path,
    canonical_home: &Path,
) -> Result<PlanCommand, String> {
    match subcommand {
        CliSubcommand::Status => Ok(PlanCommand::Status),
        CliSubcommand::Check => Ok(PlanCommand::Check),
        CliSubcommand::Apply { dry_run } => Ok(PlanCommand::Apply { dry_run }),
        CliSubcommand::Reset {
            dry_run,
            all,
            targets,
        } => {
            if all && !targets.is_empty() {
                return Err(
                    "`reset` cannot combine `--all` with explicit `<target>` paths".to_owned(),
                );
            }
            if !all && targets.is_empty() {
                return Err(
                    "`reset` requires either `--all` or at least one `<target>` path".to_owned(),
                );
            }
            let scope = if all {
                ResetScope::All
            } else {
                let mut resolved = Vec::with_capacity(targets.len());
                for raw in &targets {
                    let rel_path = normalize_target_selector(raw_home, canonical_home, raw)
                        .map_err(|error| error.to_string())?;
                    if !resolved.contains(&rel_path) {
                        resolved.push(rel_path);
                    }
                }
                let non_empty = NonEmptyRelPaths::from_vec(resolved).map_err(str::to_owned)?;
                ResetScope::Targets(non_empty)
            };
            Ok(PlanCommand::Reset { dry_run, scope })
        }
    }
}

fn resolve_home_dir(cli_home: Option<&Path>, env: &EnvConfig) -> Result<PathBuf, String> {
    let raw = match cli_home {
        Some(path) if path.as_os_str().is_empty() => {
            return Err("`--home` directory must not be empty".to_owned());
        }
        Some(path) => path.to_path_buf(),
        None => env
            .home
            .clone()
            .ok_or_else(|| "`HOME` environment variable is unset or empty".to_owned())?,
    };
    Ok(normalize_lexical_absolute(&raw).unwrap_or(raw))
}

fn resolve_manifest_path(
    cli_manifest: Option<&Path>,
    env: &EnvConfig,
    home_dir: &Path,
) -> Result<PathBuf, String> {
    if let Some(path) = cli_manifest {
        if path.as_os_str().is_empty() {
            return Err("`--manifest` path must not be empty".to_owned());
        }
        return Ok(path.to_path_buf());
    }
    if let Some(env_manifest) = &env.manifest {
        return Ok(env_manifest.clone());
    }
    let xdg_config = env
        .xdg_config_home
        .clone()
        .unwrap_or_else(|| home_dir.join(DEFAULT_CONFIG_REL));
    Ok(xdg_config.join(APP_SUBDIR).join(MANIFEST_FILENAME))
}

fn resolve_state_dir(
    cli_state_dir: Option<&Path>,
    manifest_state_dir: Option<&Path>,
    env: &EnvConfig,
    home_dir: &Path,
) -> Result<PathBuf, String> {
    if let Some(path) = cli_state_dir {
        if path.as_os_str().is_empty() {
            return Err("`--state-dir` path must not be empty".to_owned());
        }
        return resolve_explicit_state_dir(path, home_dir, "`--state-dir`");
    }
    if let Some(manifest_dir) = manifest_state_dir {
        return resolve_explicit_state_dir(manifest_dir, home_dir, "`manifest.stateDir`");
    }
    let xdg_state = env
        .xdg_state_home
        .clone()
        .unwrap_or_else(|| home_dir.join(DEFAULT_STATE_REL));
    let joined = xdg_state.join(APP_SUBDIR);
    Ok(normalize_lexical_absolute(&joined).unwrap_or(joined))
}

fn resolve_explicit_state_dir(
    path: &Path,
    home_dir: &Path,
    label: &str,
) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return normalize_lexical_absolute(path)
            .ok_or_else(|| format!("{label} `{}` escapes `/`", path.display()));
    }
    let rel = normalize_lexical_relative_dir(path)
        .map_err(|error| format!("{label} `{}`: {error}", path.display()))?;
    let mut resolved =
        normalize_lexical_absolute(home_dir).unwrap_or_else(|| home_dir.to_path_buf());
    for segment in rel.as_str().split('/') {
        resolved.push(segment);
    }
    Ok(resolved)
}

fn absolute_non_empty_path(raw: Option<OsString>) -> Option<PathBuf> {
    non_empty_path(raw).filter(|path| path.is_absolute())
}

fn non_empty_path(raw: Option<OsString>) -> Option<PathBuf> {
    raw.filter(|value| !value.is_empty()).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn test_env(home: &Path, xdg_config: Option<&Path>, xdg_state: Option<&Path>) -> EnvConfig {
        EnvConfig {
            home: Some(home.to_path_buf()),
            manifest: None,
            xdg_config_home: xdg_config.map(Path::to_path_buf),
            xdg_state_home: xdg_state.map(Path::to_path_buf),
        }
    }

    #[test]
    fn cli_parses_default_invocation_and_rejects_unknown_subcommand() {
        let unknown = run_from_args(["cohabity", "unknown-subcommand"]);
        assert_eq!(run_from_args(["cohabity"]), 0);
        assert_eq!(run_from_args(["cohabity", "--version"]), 0);
        assert_eq!(run_from_args(["cohabity", "--help"]), 0);
        assert_eq!(unknown, 2);
    }

    #[test]
    fn cli_returns_sigint_code_when_interrupted() {
        let code = run_from_args_with_interrupt(["cohabity"], || true);
        assert_eq!(code, INTERRUPTED_EXIT_CODE);
    }

    #[test]
    fn discovery_anchors_xdg_fallbacks_to_overridden_home() {
        let empty_env = EnvConfig {
            home: Some(PathBuf::from("/tmp/ambient-home")),
            manifest: None,
            xdg_config_home: None,
            xdg_state_home: None,
        };
        let overridden_home =
            resolve_home_dir(Some(Path::new("/tmp/x/../custom-alice/")), &empty_env).unwrap();
        let manifest = resolve_manifest_path(None, &empty_env, &overridden_home).unwrap();
        let state = resolve_state_dir(None, None, &empty_env, &overridden_home).unwrap();
        let relative_manifest_state = resolve_state_dir(
            None,
            Some(Path::new(".local/state/custom-drift")),
            &empty_env,
            &overridden_home,
        )
        .unwrap();

        assert_eq!(overridden_home, PathBuf::from("/tmp/custom-alice"));
        assert_eq!(
            manifest,
            PathBuf::from("/tmp/custom-alice/.config/cohabity/manifest.json")
        );
        assert_eq!(
            state,
            PathBuf::from("/tmp/custom-alice/.local/state/cohabity")
        );
        assert_eq!(
            relative_manifest_state,
            PathBuf::from("/tmp/custom-alice/.local/state/custom-drift")
        );
    }

    #[test]
    fn relative_xdg_env_vars_are_ignored_in_favor_of_home_defaults() {
        let home = PathBuf::from("/tmp/alice");
        let relative_xdg = absolute_non_empty_path(Some(OsString::from("relative/xdg")));
        let dotdot_xdg = absolute_non_empty_path(Some(OsString::from("/tmp/a/../xdg-state")));
        let env = test_env(&home, relative_xdg.as_deref(), dotdot_xdg.as_deref());

        let manifest = resolve_manifest_path(None, &env, &home).unwrap();
        let state = resolve_state_dir(None, None, &env, &home).unwrap();
        assert_eq!(
            manifest,
            PathBuf::from("/tmp/alice/.config/cohabity/manifest.json")
        );
        assert_eq!(state, PathBuf::from("/tmp/xdg-state/cohabity"));
    }

    #[test]
    fn reset_rejects_empty_and_conflicting_scopes_with_fatal_exit() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        fs::create_dir(&home).unwrap();
        let desired = temp.path().join("desired.json");
        fs::write(&desired, "{\"a\": 1}\n").unwrap();
        let manifest = temp.path().join("manifest.json");
        fs::write(
            &manifest,
            format!(
                "{{\"version\":1,\"files\":[{{\"relPath\":\"a.json\",\"stateKey\":\"a\",\"desiredSourcePath\":\"{}\"}}]}}",
                desired.display()
            ),
        )
        .unwrap();

        let no_scope = run_from_args([
            "cohabity",
            "--home",
            home.to_str().unwrap(),
            "--manifest",
            manifest.to_str().unwrap(),
            "reset",
        ]);
        let both_scopes = run_from_args([
            "cohabity",
            "--home",
            home.to_str().unwrap(),
            "--manifest",
            manifest.to_str().unwrap(),
            "reset",
            "--all",
            "a.json",
        ]);

        assert_eq!(no_scope, 2);
        assert_eq!(both_scopes, 2);
    }

    fn setup_json_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        fs::create_dir(&home).unwrap();
        let desired = temp.path().join("desired.json");
        fs::write(&desired, "{\"theme\": \"dark\"}\n").unwrap();
        let manifest = temp.path().join("manifest.json");
        fs::write(
            &manifest,
            format!(
                "{{\"version\":1,\"files\":[{{\"relPath\":\".config/app.json\",\"stateKey\":\"app\",\"mode\":\"0600\",\"desiredSourcePath\":\"{}\"}}]}}",
                desired.display()
            ),
        )
        .unwrap();
        (temp, home, state, manifest)
    }

    #[test]
    fn whole_file_json_apply_and_drift_exit_codes() {
        let (_temp, home, state, manifest) = setup_json_fixture();
        let home_arg = home.to_str().unwrap();
        let manifest_arg = manifest.to_str().unwrap();
        let state_arg = state.to_str().unwrap();

        let apply_code = run_from_args([
            "cohabity",
            "--home",
            home_arg,
            "--manifest",
            manifest_arg,
            "--state-dir",
            state_arg,
            "apply",
        ]);
        fs::write(home.join(".config/app.json"), "{\"theme\": \"light\"}\n").unwrap();
        let status_code = run_from_args([
            "cohabity",
            "--home",
            home_arg,
            "--manifest",
            manifest_arg,
            "--state-dir",
            state_arg,
            "status",
        ]);
        let dry_apply_code = run_from_args([
            "cohabity",
            "--home",
            home_arg,
            "--manifest",
            manifest_arg,
            "--state-dir",
            state_arg,
            "apply",
            "--dry-run",
        ]);

        assert_eq!(apply_code, 0);
        assert_eq!(status_code, 0);
        assert_eq!(dry_apply_code, 1);
    }

    #[test]
    fn whole_file_json_reset_writes_0600_backup_and_restores_desired() {
        let (_temp, home, state, manifest) = setup_json_fixture();
        let home_arg = home.to_str().unwrap();
        let manifest_arg = manifest.to_str().unwrap();
        let state_arg = state.to_str().unwrap();

        let apply_code = run_from_args([
            "cohabity",
            "--home",
            home_arg,
            "--manifest",
            manifest_arg,
            "--state-dir",
            state_arg,
            "apply",
        ]);
        let target_path = home.join(".config/app.json");
        fs::write(&target_path, "{\"theme\": \"light\"}\n").unwrap();
        let reset_code = run_from_args([
            "cohabity",
            "--home",
            home_arg,
            "--manifest",
            manifest_arg,
            "--state-dir",
            state_arg,
            "reset",
            ".config/app.json",
        ]);
        let backup_mode = fs::metadata(home.join(".config/app.json.cohabity-old"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let expected = concat!("{\n", "  \"theme\": \"dark\"\n", "}\n");

        assert_eq!(apply_code, 0);
        assert_eq!(reset_code, 0);
        assert_eq!(backup_mode, 0o600);
        assert_eq!(fs::read_to_string(&target_path).unwrap(), expected);
    }
}
