//! Desired-document analysis: format syntax and Invariant `I2` in one pipeline.

use std::collections::HashSet;

use crate::codec;
use crate::domain::{
    Diagnostic, DiagnosticCode, DiagnosticSubject, ManifestFile, TargetDomain, Val,
    format_pointer_label,
};
use crate::optic::{OwnershipOptic, PathLookup, ValidatedDesired};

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
    let optic = OwnershipOptic::from_domain(&file.domain);
    let set_issues = collect_set_path_issues(&optic, &tree, &file.domain);
    match optic.validate(tree) {
        Ok(validated) if set_issues.is_empty() => Ok(validated),
        Ok(_) => Err(set_issues_to_diagnostics(
            set_issues,
            &mut HashSet::new(),
            label,
            subject,
        )),
        Err(violations) => {
            let mut reported_pointers = HashSet::new();
            let mut diagnostics = Vec::with_capacity(violations.len() + set_issues.len());
            for violation in violations {
                reported_pointers.insert(violation.pointer.clone());
                diagnostics.push(i2_diagnostic(
                    label,
                    subject,
                    violation.pointer,
                    &violation.message,
                ));
            }
            diagnostics.extend(set_issues_to_diagnostics(
                set_issues,
                &mut reported_pointers,
                label,
                subject,
            ));
            Err(diagnostics)
        }
    }
}

struct SetPathIssue {
    pointer: String,
    message: String,
    dedup_pointer: bool,
}

fn collect_set_path_issues(
    optic: &OwnershipOptic,
    tree: &Val,
    domain: &TargetDomain,
) -> Vec<SetPathIssue> {
    let mut issues = Vec::new();
    let alias_mode = domain.alias_mode();
    for set_path in domain.set_paths() {
        let canonical = set_path.canonical_wire_string(alias_mode);
        let canonical_label = format_pointer_label(&canonical);
        match optic.lookup_path(tree, set_path.segments()) {
            PathLookup::Absent { pointer } => {
                let message = if pointer == canonical {
                    format!("setPaths entry `{canonical_label}` is missing in the desired document")
                } else {
                    format!(
                        "missing ancestor mapping `{}` required by setPaths",
                        format_pointer_label(&pointer)
                    )
                };
                issues.push(SetPathIssue {
                    pointer,
                    message,
                    dedup_pointer: true,
                });
            }
            PathLookup::NonMapping { pointer } => issues.push(SetPathIssue {
                pointer,
                message: "expected a mapping container".to_owned(),
                dedup_pointer: true,
            }),
            // Already emitted by `OwnershipOptic::validate`.
            PathLookup::Ambiguous(_) => {}
            PathLookup::Found(Val::Array(items)) => {
                validate_set_elements(items, &canonical, canonical_label, &mut issues);
            }
            PathLookup::Found(value) => {
                // `OwnershipOptic::validate` already rejects non-container document roots (`""`).
                if matches!(value, Val::Map(_)) || !canonical.is_empty() {
                    let message = format!(
                        "setPaths entry `{canonical_label}` must be an array in the desired document"
                    );
                    issues.push(SetPathIssue {
                        pointer: canonical,
                        message,
                        dedup_pointer: false,
                    });
                }
            }
        }
    }
    issues
}

fn validate_set_elements(
    items: &[Val],
    canonical: &str,
    canonical_label: &str,
    issues: &mut Vec<SetPathIssue>,
) {
    let mut seen = HashSet::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let element_pointer = format!("{canonical}/{index}");
        if !item.is_set_scalar() {
            issues.push(SetPathIssue {
                pointer: element_pointer,
                message: format!(
                    "setPaths entry `{canonical_label}` element must be a non-null scalar"
                ),
                dedup_pointer: false,
            });
        } else if !seen.insert(item) {
            issues.push(SetPathIssue {
                pointer: element_pointer,
                message: format!("setPaths entry `{canonical_label}` contains duplicate element"),
                dedup_pointer: false,
            });
        }
    }
}

fn set_issues_to_diagnostics(
    issues: Vec<SetPathIssue>,
    reported_pointers: &mut HashSet<String>,
    label: &str,
    subject: &DiagnosticSubject,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::with_capacity(issues.len());
    for issue in issues {
        if issue.dedup_pointer && !reported_pointers.insert(issue.pointer.clone()) {
            continue;
        }
        diagnostics.push(i2_diagnostic(label, subject, issue.pointer, &issue.message));
    }
    diagnostics
}

fn i2_diagnostic(
    label: &str,
    subject: &DiagnosticSubject,
    pointer: String,
    message: &str,
) -> Diagnostic {
    Diagnostic::new(
        DiagnosticCode::DesiredI2,
        subject.clone(),
        format!("`{label}`: desired document violates I2: {message}"),
    )
    .at(pointer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        AliasMode, ConfigFormat, DesiredSourcePath, FileMode, GuardedPath, RelPath, SetPath,
        StateKey, TargetDomain,
    };

    fn file_with_sets(guarded: &[&str], sets: &[&str]) -> ManifestFile {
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
                sets.iter()
                    .map(|raw| SetPath::parse(raw).unwrap())
                    .collect(),
                AliasMode::None,
            )
            .unwrap(),
            desired_source_path: DesiredSourcePath::parse("/a.json").unwrap(),
        }
    }

    #[test]
    fn reports_syntax_once_and_every_missing_guarded_path_with_its_pointer() {
        let file = file_with_sets(&["/x", "/y"], &[]);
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

    #[test]
    fn accumulates_set_path_element_errors_and_dedups_missing_guarded_ancestors() {
        let bad_elements = file_with_sets(&[""], &["/allow", "/other"]);
        let nested_missing = file_with_sets(&["/g"], &["/g/a", "/g/b"]);
        let subject = DiagnosticSubject::Manifest;

        let elem_errors = analyze_desired(
            &bad_elements,
            &subject,
            r#"{"allow": [5, null, {"k": 1}, 5.0], "other": {}}"#,
        )
        .unwrap_err();
        let missing_errors = analyze_desired(&nested_missing, &subject, "{}").unwrap_err();

        assert_eq!(
            elem_errors
                .iter()
                .map(|diagnostic| diagnostic.pointer.as_deref())
                .collect::<Vec<_>>(),
            [
                Some("/allow/1"),
                Some("/allow/2"),
                Some("/allow/3"),
                Some("/other")
            ]
        );
        assert_eq!(missing_errors.len(), 1);
        assert_eq!(missing_errors[0].pointer.as_deref(), Some("/g"));
    }

    #[test]
    fn validates_root_set_path_variants() {
        fn pointers(errors: &[Diagnostic]) -> Vec<Option<&str>> {
            errors
                .iter()
                .map(|diagnostic| diagnostic.pointer.as_deref())
                .collect()
        }
        let root_file = file_with_sets(&[""], &[""]);
        let subject = DiagnosticSubject::Manifest;

        let empty_result = analyze_desired(&root_file, &subject, "[]");
        let object_errors = analyze_desired(&root_file, &subject, "{}").unwrap_err();
        let scalar_errors = analyze_desired(&root_file, &subject, "42").unwrap_err();

        assert!(empty_result.is_ok());
        assert_eq!(pointers(&object_errors), [Some("")]);
        assert_eq!(pointers(&scalar_errors), [Some("")]);
    }

    #[test]
    fn validates_protojson_set_path_and_neutral_shared_ancestor_message() {
        let shared_missing = file_with_sets(&[""], &["/g/a", "/g/b"]);
        let mut proto_file = file_with_sets(&["/userSettings"], &[]);
        proto_file.domain = TargetDomain::new(
            vec![GuardedPath::parse("/userSettings").unwrap()],
            Vec::new(),
            vec![SetPath::parse("/user_settings/allow_list").unwrap()],
            AliasMode::Protojson,
        )
        .unwrap();
        let subject = DiagnosticSubject::Manifest;

        let proto_result = analyze_desired(
            &proto_file,
            &subject,
            r#"{"user_settings": {"allowList": ["a", "b"]}}"#,
        );
        let shared_errors = analyze_desired(&shared_missing, &subject, "{}").unwrap_err();

        assert!(proto_result.is_ok());
        assert_eq!(shared_errors.len(), 1);
        assert_eq!(shared_errors[0].pointer.as_deref(), Some("/g"));
        assert!(!shared_errors[0].message.contains("/g/a"));
    }
}
