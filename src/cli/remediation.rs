//! Copy-pasteable POSIX-quoted `-k <stateKey>` remediation command rendering.

use std::ffi::OsStr;

use crate::domain::{RemediationArgv, StateKey};
use crate::report::{NextStep, Verb};

use super::args::{CliHostArgs, LONG_HOME, LONG_MANIFEST, LONG_STATE_DIR, SHORT_KEY};

const POSIX_RESERVED_WORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "do", "done", "case", "esac", "while", "until", "for", "in",
];

/// Builds a copy-pasteable `reset -k ...` follow-up step, omitting it when any path override is non-UTF-8.
pub(super) fn build_next_steps(
    prefix: &RemediationArgv,
    host: &CliHostArgs,
    reset_keys: &[&StateKey],
) -> Option<NextStep> {
    if reset_keys.is_empty() {
        return None;
    }
    let mut argv = prefix.as_slice().to_vec();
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
    for key in reset_keys {
        argv.push(key_flag.clone());
        argv.push(key.as_str().to_owned());
    }
    let quoted = argv
        .iter()
        .enumerate()
        .map(|(index, arg)| quote_shell_arg(index, arg))
        .collect::<Option<Vec<_>>>()?;
    Some(NextStep {
        action: Verb::Reset.as_str(),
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

        let step = build_next_steps(&RemediationArgv::default(), &host, &keys).unwrap();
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

        let step = build_next_steps(&prefix, &CliHostArgs::default(), &keys).unwrap();
        let reserved_step =
            build_next_steps(&reserved_prefix, &CliHostArgs::default(), &keys).unwrap();
        assert!(build_next_steps(&RemediationArgv::default(), &non_utf8_host, &keys).is_none());
        assert!(step.command.starts_with("'FOO=bar' "));
        assert!(reserved_step.command.starts_with("'if' "));
        assert_eq!(shlex::split(&step.command).unwrap(), step.argv);
    }
}
