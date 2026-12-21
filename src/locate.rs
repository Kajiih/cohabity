//! Pure host-location policy: home, manifest, and `<stateDir>` precedence.
//!
//! Every precedence rule of the host-location contract lives here exactly once. Callers capture
//! the process environment into an [`EnvSnapshot`], pass command-line overrides as [`HostArgs`],
//! and receive [`Resolved`] values that remember where each path came from.

omnicoach_arch::architecture_component!(Locate);

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::domain::{AbsDir, Diagnostic, DiagnosticCode, DiagnosticSubject, StateDirSpec};

const APP_SUBDIR: &str = "cohabity";
const DEFAULT_CONFIG_REL: &str = ".config";
const DEFAULT_STATE_REL: &str = ".local/state/cohabity";
const MANIFEST_FILENAME: &str = "manifest.json";

/// Origin of a resolved host path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathSource {
    /// Explicit command-line flag.
    CliFlag,
    /// Environment variable (`HOME` or `COHABITY_MANIFEST`).
    EnvVar,
    /// Manifest `stateDir` field.
    Manifest,
    /// XDG base directory (`XDG_CONFIG_HOME` or `XDG_STATE_HOME`).
    XdgDefault,
    /// Default location beneath the resolved home directory.
    HomeDefault,
}

impl PathSource {
    /// Returns the canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CliFlag => "cli_flag",
            Self::EnvVar => "env_var",
            Self::Manifest => "manifest",
            Self::XdgDefault => "xdg_default",
            Self::HomeDefault => "home_default",
        }
    }
}

/// A resolved value paired with the source that determined it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved<T> {
    /// Resolved value.
    pub value: T,
    /// Where the value came from.
    pub source: PathSource,
}

impl<T> Resolved<T> {
    const fn new(value: T, source: PathSource) -> Self {
        Self { value, source }
    }
}

/// Process environment relevant to host-location resolution, captured once at the shell edge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvSnapshot {
    home: Option<PathBuf>,
    manifest: Option<PathBuf>,
    xdg_config_home: Option<AbsDir>,
    xdg_state_home: Option<AbsDir>,
}

impl EnvSnapshot {
    /// Builds a snapshot from raw variable values, ignoring empty values and invalid/relative
    /// `XDG_*` values (per the XDG Base Directory specification).
    #[must_use]
    pub fn from_vars(
        home: Option<OsString>,
        manifest: Option<OsString>,
        xdg_config_home: Option<OsString>,
        xdg_state_home: Option<OsString>,
    ) -> Self {
        Self {
            home: non_empty_path(home),
            manifest: non_empty_path(manifest),
            xdg_config_home: non_empty_path(xdg_config_home)
                .and_then(|path| AbsDir::parse(&path).ok()),
            xdg_state_home: non_empty_path(xdg_state_home)
                .and_then(|path| AbsDir::parse(&path).ok()),
        }
    }
}

/// Host-location overrides given on the command line (validated in `Locate` for uniform diagnostics).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostArgs {
    /// Explicit home directory override.
    pub home: Option<PathBuf>,
    /// Explicit manifest path override.
    pub manifest: Option<PathBuf>,
    /// Explicit `<stateDir>` override (absolute or home-relative).
    pub state_dir: Option<PathBuf>,
}

/// Host paths resolved so far for an invocation, extended progressively as stages succeed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostContext {
    /// Resolved home directory (`None` for offline commands or before home resolution).
    pub home: Option<Resolved<AbsDir>>,
    /// Resolved manifest path.
    pub manifest: Option<Resolved<PathBuf>>,
    /// Resolved `<stateDir>`.
    pub state_dir: Option<Resolved<AbsDir>>,
}

/// Resolves the home directory: explicit override, then `HOME`.
pub fn resolve_home(cli: Option<&Path>, env: &EnvSnapshot) -> Result<Resolved<AbsDir>, Diagnostic> {
    let (raw, source) = match cli {
        Some(path) => (path, PathSource::CliFlag),
        None => (
            env.home.as_deref().ok_or_else(|| {
                location_error(
                    DiagnosticSubject::Home,
                    "`HOME` is unset or empty and no explicit home directory was provided",
                )
            })?,
            PathSource::EnvVar,
        ),
    };
    AbsDir::parse(raw)
        .map(|home| Resolved::new(home, source))
        .map_err(|error| {
            location_error(DiagnosticSubject::Home, format!("home directory: {error}"))
        })
}

/// Resolves the manifest for host-touching commands: explicit override, `COHABITY_MANIFEST`,
/// `$XDG_CONFIG_HOME/cohabity/manifest.json` (only when home came from the environment), then
/// `<home>/.config/cohabity/manifest.json`.
pub fn resolve_manifest(
    cli: Option<&Path>,
    home: &Resolved<AbsDir>,
    env: &EnvSnapshot,
) -> Result<Resolved<PathBuf>, Diagnostic> {
    if let Some(explicit) = explicit_manifest(cli, env)? {
        return Ok(explicit);
    }
    let base = ambient_xdg(env.xdg_config_home.as_ref(), home).unwrap_or_else(|| {
        Resolved::new(
            home.value.join_literal(DEFAULT_CONFIG_REL),
            PathSource::HomeDefault,
        )
    });
    Ok(manifest_under(&base))
}

/// Resolves the manifest for offline commands without a verified home directory: explicit
/// override, `COHABITY_MANIFEST`, `$XDG_CONFIG_HOME/cohabity/manifest.json`, then
/// `$HOME/.config/cohabity/manifest.json`.
pub fn resolve_offline_manifest(
    cli: Option<&Path>,
    env: &EnvSnapshot,
) -> Result<Resolved<PathBuf>, Diagnostic> {
    if let Some(explicit) = explicit_manifest(cli, env)? {
        return Ok(explicit);
    }
    if let Some(xdg) = &env.xdg_config_home {
        return Ok(manifest_under(&Resolved::new(
            xdg.clone(),
            PathSource::XdgDefault,
        )));
    }
    let Some(raw_home) = env.home.as_deref() else {
        return Err(location_error(
            DiagnosticSubject::Manifest,
            "cannot locate the manifest: provide an explicit manifest path or set `COHABITY_MANIFEST`, `XDG_CONFIG_HOME`, or `HOME`",
        ));
    };
    let home = AbsDir::parse(raw_home).map_err(|error| {
        location_error(
            DiagnosticSubject::Manifest,
            format!("cannot locate the manifest from `HOME`: {error}"),
        )
    })?;
    Ok(manifest_under(&Resolved::new(
        home.join_literal(DEFAULT_CONFIG_REL),
        PathSource::HomeDefault,
    )))
}

/// Resolves an explicit CLI `<stateDir>` override against `home`, failing with `Location`.
pub fn resolve_explicit_state_dir(
    cli: &Path,
    home: &Resolved<AbsDir>,
) -> Result<Resolved<AbsDir>, Diagnostic> {
    StateDirSpec::parse(cli)
        .map(|spec| Resolved::new(spec.resolve(&home.value), PathSource::CliFlag))
        .map_err(|error| location_error(DiagnosticSubject::StateDir, error.to_string()))
}

/// Resolves the non-CLI `<stateDir>` fallback: manifest `stateDir`,
/// `$XDG_STATE_HOME/cohabity` (only when home came from the environment), then
/// `<home>/.local/state/cohabity`. Relative settings anchor beneath the home directory.
#[must_use]
pub fn resolve_default_state_dir(
    manifest: Option<&StateDirSpec>,
    home: &Resolved<AbsDir>,
    env: &EnvSnapshot,
) -> Resolved<AbsDir> {
    if let Some(spec) = manifest {
        return Resolved::new(spec.resolve(&home.value), PathSource::Manifest);
    }
    ambient_xdg(env.xdg_state_home.as_ref(), home).map_or_else(
        || {
            Resolved::new(
                home.value.join_literal(DEFAULT_STATE_REL),
                PathSource::HomeDefault,
            )
        },
        |base| Resolved::new(base.value.join_literal(APP_SUBDIR), base.source),
    )
}

fn non_empty_path(raw: Option<OsString>) -> Option<PathBuf> {
    raw.filter(|value| !value.is_empty()).map(PathBuf::from)
}

fn explicit_manifest(
    cli: Option<&Path>,
    env: &EnvSnapshot,
) -> Result<Option<Resolved<PathBuf>>, Diagnostic> {
    let candidate = cli.map(|path| (path, PathSource::CliFlag)).or_else(|| {
        env.manifest
            .as_deref()
            .map(|path| (path, PathSource::EnvVar))
    });
    let Some((path, source)) = candidate else {
        return Ok(None);
    };
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(location_error(
            DiagnosticSubject::Manifest,
            "manifest path must be non-empty without NUL bytes",
        ));
    }
    Ok(Some(Resolved::new(path.to_path_buf(), source)))
}

fn location_error(subject: DiagnosticSubject, message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(DiagnosticCode::Location, subject, message)
}

/// Returns an ambient XDG base directory unless home was explicitly overridden.
fn ambient_xdg(xdg: Option<&AbsDir>, home: &Resolved<AbsDir>) -> Option<Resolved<AbsDir>> {
    if home.source == PathSource::CliFlag {
        return None;
    }
    xdg.map(|base| Resolved::new(base.clone(), PathSource::XdgDefault))
}

fn manifest_under(config_base: &Resolved<AbsDir>) -> Resolved<PathBuf> {
    Resolved::new(
        config_base
            .value
            .as_path()
            .join(APP_SUBDIR)
            .join(MANIFEST_FILENAME),
        config_base.source,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const AMBIENT_HOME: &str = "/tmp/ambient-home";

    fn ambient_env() -> EnvSnapshot {
        EnvSnapshot::from_vars(
            Some(AMBIENT_HOME.into()),
            None,
            Some("/tmp/ambient-home/.config".into()),
            Some("/tmp/ambient-home/.local/state".into()),
        )
    }

    #[test]
    fn explicit_home_confines_defaults_beneath_it_and_ignores_ambient_xdg() {
        let env = ambient_env();
        let home = resolve_home(Some(Path::new("/tmp/x/../custom-alice/")), &env).unwrap();

        assert_eq!(home.value.as_path(), Path::new("/tmp/custom-alice"));
        assert_eq!(
            resolve_manifest(None, &home, &env).unwrap().value,
            PathBuf::from("/tmp/custom-alice/.config/cohabity/manifest.json")
        );
        assert_eq!(
            resolve_default_state_dir(None, &home, &env).value.as_path(),
            Path::new("/tmp/custom-alice/.local/state/cohabity")
        );
    }

    #[test]
    fn ambient_home_uses_xdg_and_normalizes_or_ignores_invalid_xdg_values() {
        let env = EnvSnapshot::from_vars(
            Some(AMBIENT_HOME.into()),
            None,
            Some("relative/xdg".into()),
            Some("/tmp/a/../xdg-state".into()),
        );
        let home = resolve_home(None, &env).unwrap();

        assert_eq!(home.source, PathSource::EnvVar);
        assert_eq!(
            resolve_manifest(None, &home, &env).unwrap().source,
            PathSource::HomeDefault
        );
        assert_eq!(
            resolve_default_state_dir(None, &home, &env).value.as_path(),
            Path::new("/tmp/xdg-state/cohabity")
        );
    }

    #[test]
    fn state_dir_prefers_cli_over_manifest_and_anchors_relative_settings_under_home() {
        let env = ambient_env();
        let home = resolve_home(None, &env).unwrap();
        let manifest = StateDirSpec::parse(Path::new(".local/state/custom")).unwrap();

        let from_cli = resolve_explicit_state_dir(Path::new("cli-state"), &home).unwrap();
        let from_manifest = resolve_default_state_dir(Some(&manifest), &home, &env);
        let bad_cli = resolve_explicit_state_dir(Path::new("../escape"), &home);
        assert_eq!(
            from_cli.value.as_path(),
            Path::new("/tmp/ambient-home/cli-state")
        );
        assert_eq!(from_manifest.source, PathSource::Manifest);
        assert_eq!(bad_cli.unwrap_err().code, DiagnosticCode::Location);
    }

    #[test]
    fn offline_manifest_validates_and_normalizes_home_like_host_commands() {
        let empty = EnvSnapshot::default();
        let relative_home = EnvSnapshot::from_vars(Some("rel/home".into()), None, None, None);
        let unnormalized = EnvSnapshot::from_vars(Some("/tmp/x/../alice".into()), None, None, None);
        let bad_home_error = resolve_offline_manifest(None, &relative_home).unwrap_err();

        assert_eq!(
            resolve_offline_manifest(None, &empty).unwrap_err().code,
            DiagnosticCode::Location
        );
        assert_eq!(bad_home_error.code, DiagnosticCode::Location);
        assert_eq!(bad_home_error.subject, DiagnosticSubject::Manifest);
        assert_eq!(
            resolve_offline_manifest(None, &unnormalized).unwrap().value,
            PathBuf::from("/tmp/alice/.config/cohabity/manifest.json")
        );
    }

    #[test]
    fn offline_manifest_precedence_ignores_invalid_home_when_overridden() {
        let with_env = EnvSnapshot::from_vars(
            Some("rel/home".into()),
            Some("/etc/cohabity.json".into()),
            Some("/tmp/xdg-cfg".into()),
            None,
        );
        let with_xdg = EnvSnapshot::from_vars(
            Some("rel/home".into()),
            None,
            Some("/tmp/xdg-cfg".into()),
            None,
        );

        let from_cli = resolve_offline_manifest(Some(Path::new("/cli.json")), &with_env).unwrap();
        let from_env = resolve_offline_manifest(None, &with_env).unwrap();
        let from_xdg = resolve_offline_manifest(None, &with_xdg).unwrap();

        assert_eq!(from_cli.source, PathSource::CliFlag);
        assert_eq!(from_env.source, PathSource::EnvVar);
        assert_eq!(from_xdg.source, PathSource::XdgDefault);
        assert_eq!(
            from_xdg.value,
            PathBuf::from("/tmp/xdg-cfg/cohabity/manifest.json")
        );
    }

    #[test]
    fn explicit_manifest_rejects_empty_and_nul_paths() {
        let env = ambient_env();
        let home = resolve_home(None, &env).unwrap();

        assert_eq!(
            resolve_manifest(Some(Path::new("")), &home, &env)
                .unwrap_err()
                .code,
            DiagnosticCode::Location
        );
        assert_eq!(
            resolve_offline_manifest(Some(Path::new("/tmp/bad\0.json")), &env)
                .unwrap_err()
                .code,
            DiagnosticCode::Location
        );
    }
}
