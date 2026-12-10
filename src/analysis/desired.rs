//! Desired-document analysis: format syntax and Invariant `I2` in one pipeline.

use crate::codec;
use crate::domain::{Diagnostic, DiagnosticCode, DiagnosticSubject, ManifestFile};
use crate::optic::{OwnershipOptic, ValidatedDesired};

/// Parses `text` as the desired document of `file` and proves Invariant `I2`, reporting every
/// violation against `subject`.
pub fn analyze_desired(
    file: &ManifestFile,
    subject: &DiagnosticSubject,
    text: &str,
) -> Result<ValidatedDesired, Vec<Diagnostic>> {
    let label = file.rel_path.as_str();
    let tree = codec::parse(file.format, text).map_err(|error| {
        vec![Diagnostic::new(
            DiagnosticCode::DesiredSyntax,
            subject.clone(),
            format!("`{label}`: invalid desired document: {error}"),
        )]
    })?;
    OwnershipOptic::from_domain(&file.domain)
        .validate(tree)
        .map_err(|violations| {
            violations
                .into_iter()
                .map(|violation| {
                    Diagnostic::new(
                        DiagnosticCode::DesiredI2,
                        subject.clone(),
                        format!(
                            "`{label}`: desired document violates I2: {}",
                            violation.message
                        ),
                    )
                    .at(violation.pointer)
                })
                .collect()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        AliasMode, ConfigFormat, DesiredSourcePath, FileMode, GuardedPath, RelPath, StateKey,
        TargetDomain,
    };

    fn file_guarding(guarded: &[&str]) -> ManifestFile {
        ManifestFile {
            rel_path: RelPath::parse("a.json").unwrap(),
            state_key: StateKey::parse("a").unwrap(),
            group: None,
            format: ConfigFormat::Json,
            mode: FileMode::from_u32(0o600).unwrap(),
            create_if_missing: true,
            domain: TargetDomain::new(
                guarded
                    .iter()
                    .map(|raw| GuardedPath::parse(raw).unwrap())
                    .collect(),
                Vec::new(),
                AliasMode::None,
            )
            .unwrap(),
            desired_source_path: DesiredSourcePath::parse("/a.json").unwrap(),
        }
    }

    #[test]
    fn reports_syntax_once_and_every_missing_guarded_path_with_its_pointer() {
        let file = file_guarding(&["/x", "/y"]);
        let subject = DiagnosticSubject::Manifest;

        let syntax = analyze_desired(&file, &subject, "{broken").unwrap_err();
        let missing = analyze_desired(&file, &subject, "{\"z\": 1}").unwrap_err();
        assert_eq!(syntax[0].code, DiagnosticCode::DesiredSyntax);
        assert_eq!(
            missing
                .iter()
                .map(|diagnostic| diagnostic.pointer.as_deref())
                .collect::<Vec<_>>(),
            [Some("/x"), Some("/y")]
        );
    }
}
