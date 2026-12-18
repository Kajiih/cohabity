//! Copy-pasteable POSIX-quoted `-k <stateKey>` remediation command rendering.

use std::ffi::OsStr;

use crate::domain::{RemediationArgv, StateKey};
use crate::report::{NextStep, NextStepAction, Verb};

use super::args::{CliHostArgs, LONG_HOME, LONG_MANIFEST, LONG_STATE_DIR, SHORT_KEY};

const POSIX_RESERVED_WORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "do", "done", "case", "esac", "while", "until", "for", "in",
];

/// Builds copy-pasteable `reset -k ...` and (when eligible) `ignore -k ...` follow-up steps,
/// omitting any step when a host path override is non-UTF-8.
pub(super) fn build_next_steps(
    prefix: &RemediationArgv,
    host: &CliHostArgs,
    reset_keys: &[&StateKey],
    ignore_keys: &[&StateKey],
) -> Vec<NextStep> {
    let mut steps = Vec::new();
    let reset_prefix: Vec<&str> = prefix.as_slice().iter().map(String::as_str).collect();
    if let Some(step) = build_command_step(NextStepAction::Reset, &reset_prefix, host, reset_keys) {
        steps.push(step);
    }
    let ignore_prefix = [env!("CARGO_PKG_NAME"), Verb::Ignore.as_str()];
    if let Some(step) =
        build_command_step(NextStepAction::Ignore, &ignore_prefix, host, ignore_keys)
    {
        steps.push(step);
    }
    steps
}

fn build_command_step(
    action: NextStepAction,
    prefix: &[&str],
    host: &CliHostArgs,
    keys: &[&StateKey],
) -> Option<NextStep> {
    if keys.is_empty() {
        return None;
    }
    let mut argv: Vec<String> = prefix.iter().map(|token| (*token).to_owned()).collect();
    if let Some(home) = &host.home {
        push_override_flag(&mut argv, LONG_HOME, home.as_os_str())?;
    }
    if let Some(manifest) = &host.manifest {
        push_override_flag(&mut argv, LONG_MANIFEST, manifest.as_os_str())?;
    }
    if let Some(state_dir) = &host.state_dir {
        push_override_flag(&mut argv, LONG_STATE_DIR, state_dir.as_os_str())?;
    }
    let key_flag = format!("-{SHORT_KEY}");
    for key in keys {
        argv.push(key_flag.clone());
        argv.push(key.as_str().to_owned());
    }
    let quoted = argv
        .iter()
        .enumerate()
        .map(|(index, arg)| quote_shell_arg(index, arg))
        .collect::<Option<Vec<_>>>()?;
    Some(NextStep {
        action,
        argv,
        command: quoted.join(" "),
    })
}

fn push_override_flag(argv: &mut Vec<String>, long_name: &str, raw_value: &OsStr) -> Option<()> {
    let value = raw_value.to_str()?;
    if value.starts_with('-') {
        argv.push(format!("--{long_name}={value}"));
    } else {
        argv.push(format!("--{long_name}"));
        argv.push(value.to_owned());
    }
    Some(())
}

fn quote_shell_arg(index: usize, arg: &str) -> Option<String> {
    let quoted = shlex::try_quote(arg).ok()?.into_owned();
    let needs_command_word_quotes =
        index == 0 && quoted == arg && (arg.contains('=') || POSIX_RESERVED_WORDS.contains(&arg));
    if needs_command_word_quotes {
        Some(format!("'{arg}'"))
    } else {
        Some(quoted)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::PathBuf;

    use super::*;

    const BIN: &str = "cohabity";
    const FLAG_HOME: &str = "--home";
    const FLAG_KEY_SHORT: &str = "-k";
    const CMD_RESET: &str = "reset";

    #[test]
    fn next_steps_uses_key_flags_and_equals_for_leading_dash_overrides() {
        let host = CliHostArgs {
            home: Some(PathBuf::from("/tmp/my home")),
            manifest: Some(PathBuf::from("-manifest.json")),
            state_dir: Some(PathBuf::from("-state")),
        };
        let alpha = StateKey::parse("alpha").unwrap();
        let beta = StateKey::parse("beta").unwrap();
        let keys = [&alpha, &beta];

        let steps = build_next_steps(&RemediationArgv::default(), &host, &keys, &keys);
        let step = &steps[0];
        assert_eq!(
            step.argv,
            vec![
                BIN,
                CMD_RESET,
                FLAG_HOME,
                "/tmp/my home",
                "--manifest=-manifest.json",
                "--state-dir=-state",
                FLAG_KEY_SHORT,
                "alpha",
                FLAG_KEY_SHORT,
                "beta",
            ]
        );
        assert_eq!(shlex::split(&step.command).unwrap(), step.argv);
        assert_eq!(steps[1].action, NextStepAction::Ignore);
        assert_eq!(
            &steps[1].argv[steps[1].argv.len() - 4..],
            ["-k", "alpha", "-k", "beta"]
        );
    }

    #[test]
    fn next_steps_omits_command_on_non_utf8_override_and_quotes_argv0_with_equals() {
        let non_utf8_host = CliHostArgs {
            home: Some(PathBuf::from(OsString::from_vec(vec![b'/', 0xff]))),
            manifest: None,
            state_dir: None,
        };
        let alpha = StateKey::parse("alpha").unwrap();
        let keys = [&alpha];
        let prefix =
            RemediationArgv::parse(vec!["FOO=bar".to_owned(), CMD_RESET.to_owned()]).unwrap();
        let reserved_prefix =
            RemediationArgv::parse(vec!["if".to_owned(), CMD_RESET.to_owned()]).unwrap();

        let step = build_next_steps(&prefix, &CliHostArgs::default(), &keys, &[])
            .pop()
            .unwrap();
        let reserved_step = build_next_steps(&reserved_prefix, &CliHostArgs::default(), &keys, &[])
            .pop()
            .unwrap();
        assert_eq!(
            build_next_steps(&RemediationArgv::default(), &non_utf8_host, &keys, &[]),
            Vec::new()
        );
        assert!(step.command.starts_with("'FOO=bar' "));
        assert!(reserved_step.command.starts_with("'if' "));
        assert_eq!(shlex::split(&step.command).unwrap(), step.argv);
    }
}
