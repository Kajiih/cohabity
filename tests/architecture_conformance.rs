//! Architecture component catalog completeness, visibility, and Python bridge boundary tests.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use cohabity::architecture::ArchitectureComponent;

const CRATE_NAME: &str = "cohabity";

#[test]
fn every_catalog_component_has_matching_root_declaration() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let missing = collect_missing_declarations(&src_dir);
    assert_eq!(missing, Vec::<String>::new());
}

#[test]
fn top_level_src_modules_match_architecture_catalog() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let actual = collect_actual_library_stems(&src_dir).expect("src directory must be readable");
    assert_eq!(actual, collect_expected_library_stems());
}

#[test]
fn crate_public_surface_exposes_only_cli_and_architecture() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let lib_source =
        fs::read_to_string(src_dir.join("lib.rs")).expect("src/lib.rs must be readable");
    let stripped = strip_comments_and_strings(&lib_source);
    let public_decls = collect_public_lib_decls(&stripped);
    let macro_exports =
        collect_library_macro_exports(&src_dir).expect("library sources must be readable");
    assert_eq!(
        public_decls,
        BTreeSet::from([
            "pub mod architecture;".to_owned(),
            "pub mod cli;".to_owned()
        ])
    );
    assert_eq!(macro_exports, vec!["architecture_component".to_owned()]);
}

#[test]
fn py_manifest_depends_only_on_crate_and_pyo3() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates")
        .join("cohabity-py")
        .join("Cargo.toml");
    let raw = fs::read_to_string(&manifest_path).expect("py Cargo.toml must be readable");
    let parsed: toml::Table = raw.parse().expect("py Cargo.toml must be valid TOML");
    let mut dependency_tables = BTreeSet::new();
    collect_dependency_tables(&parsed, "", &mut dependency_tables);
    let lib_test = parsed
        .get("lib")
        .and_then(toml::Value::as_table)
        .and_then(|lib| lib.get("test"))
        .and_then(toml::Value::as_bool);
    let dependency_keys: BTreeSet<String> = parsed
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .map(|table| table.keys().cloned().collect())
        .unwrap_or_default();

    assert_eq!(
        dependency_tables,
        BTreeSet::from(["dependencies".to_owned()])
    );
    assert_eq!(lib_test, Some(false));
    assert_eq!(
        dependency_keys,
        BTreeSet::from([CRATE_NAME.to_owned(), "pyo3".to_owned()])
    );
}

#[test]
fn py_bridge_calls_cli_only() {
    let py_src_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates")
        .join("cohabity-py")
        .join("src");
    let rust_files = collect_rust_files(&py_src_dir).expect("py src directory must be readable");
    let (saw_cli_call, violations) =
        scan_crate_paths(&rust_files).expect("Python bridge Rust file must be readable");
    assert_ne!(rust_files, Vec::<PathBuf>::new());
    assert!(saw_cli_call);
    assert_eq!(violations, Vec::<String>::new());
}

#[test]
fn scanner_catches_block_comments_char_literals_and_leading_colons() {
    let char_quote = strip_comments_and_strings(concat!(
        "/* /* nested cohabity::engine::reconcile */ still comment */\n",
        "let quote = '\"';\n",
        "use cohabity as hidden;\n",
    ));
    let byte_quote = strip_comments_and_strings(concat!(
        "let unicode_quote = '\\u{00_00_22}';\n",
        "let byte_quote = b'\"';\n",
        "let raw = r#\"cohabity::engine::raw\"#;\n",
        "let braw = br#\"cohabity::engine::braw\"#;\n",
        "let craw = cr#\"cohabity::engine::craw\"#;\n",
        "fn helper<'a>(_x: &'a str) { cohabity::cli::run_from_args([\"a\"]); ::cohabity::engine::reconcile(); }\n",
    ));
    let (char_saw_cli, char_violations) =
        scan_source_crate_paths(Path::new("char_test.rs"), &char_quote);
    let (byte_saw_cli, byte_violations) =
        scan_source_crate_paths(Path::new("byte_test.rs"), &byte_quote);

    assert!(!char_saw_cli);
    assert_eq!(char_violations.len(), 1);
    assert!(byte_saw_cli);
    assert_eq!(byte_violations.len(), 1);
}

#[test]
fn scanner_catches_same_line_macros_and_unrestricted_pub_decls() {
    let macros = collect_macro_exports(&strip_comments_and_strings(concat!(
        "#[macro_export] macro_rules! leaked { () => {}; }\n",
        "/* #[macro_export] macro_rules! ignored {} */\n",
    )));
    let pub_decls = collect_public_lib_decls(&strip_comments_and_strings(concat!(
        "pub(crate) mod internal;\n",
        "#[doc(hidden)]pub mod attr_adjacent;\n",
        "pub\nmod next_line;\n",
        "pub\tmod tabbed;\n",
    )));

    assert_eq!(macros, vec!["leaked".to_owned()]);
    assert_eq!(
        pub_decls,
        BTreeSet::from([
            "#[doc(hidden)]pub mod attr_adjacent;".to_owned(),
            "pub".to_owned(),
            "pub\tmod tabbed;".to_owned(),
        ])
    );
}

fn collect_public_lib_decls(stripped_source: &str) -> BTreeSet<String> {
    stripped_source
        .lines()
        .map(str::trim)
        .filter(|line| line_has_unrestricted_pub(line))
        .map(str::to_owned)
        .collect()
}

fn line_has_unrestricted_pub(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0usize;
    while let Some(pos) = line[offset..].find("pub") {
        let start = offset + pos;
        let end = start + "pub".len();
        let before_ok = start == 0 || !is_ident_char(bytes[start - 1] as char);
        let after_ok = bytes.get(end).is_none_or(u8::is_ascii_whitespace);
        if before_ok && after_ok {
            return true;
        }
        offset = end;
    }
    false
}

fn collect_library_macro_exports(src_dir: &Path) -> io::Result<Vec<String>> {
    let bin_dir = src_dir.join("bin");
    let mut exports = Vec::new();
    for path in collect_rust_files(src_dir)? {
        if path.starts_with(&bin_dir) {
            continue;
        }
        let source = fs::read_to_string(&path)?;
        exports.extend(collect_macro_exports(&strip_comments_and_strings(&source)));
    }
    Ok(exports)
}

fn collect_macro_exports(stripped_source: &str) -> Vec<String> {
    let mut exports = Vec::new();
    let mut waiting_for_macro = false;
    for raw_line in stripped_source.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if waiting_for_macro {
            if line.starts_with("#[") {
                continue;
            }
            waiting_for_macro = false;
            exports.push(extract_macro_name(line));
            continue;
        }
        if let Some((_, after)) = line.split_once("macro_export") {
            let tail = after.trim_start().trim_start_matches(']').trim();
            if tail.is_empty() || tail.starts_with("#[") {
                waiting_for_macro = true;
            } else {
                exports.push(extract_macro_name(tail));
            }
        }
    }
    if waiting_for_macro {
        exports.push("<dangling-macro_export>".to_owned());
    }
    exports
}

fn extract_macro_name(line: &str) -> String {
    line.strip_prefix("macro_rules!")
        .and_then(|rest| rest.trim().split([' ', '{', '(']).next())
        .filter(|name| !name.is_empty())
        .unwrap_or("<non-macro_rules>")
        .to_owned()
}

fn collect_dependency_tables(table: &toml::Table, prefix: &str, out: &mut BTreeSet<String>) {
    for (key, value) in table {
        let full_key = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if key.to_ascii_lowercase().contains("dependencies") {
            out.insert(full_key.clone());
        }
        if let Some(child) = value.as_table() {
            collect_dependency_tables(child, &full_key, out);
        }
    }
}

fn collect_rust_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(collect_rust_files(&path)?);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn scan_crate_paths(rust_files: &[PathBuf]) -> io::Result<(bool, Vec<String>)> {
    let mut saw_cli_call = false;
    let mut violations = Vec::new();
    for path in rust_files {
        let source = fs::read_to_string(path)?;
        let stripped = strip_comments_and_strings(&source);
        let (file_saw_cli, file_violations) = scan_source_crate_paths(path, &stripped);
        saw_cli_call |= file_saw_cli;
        violations.extend(file_violations);
    }
    Ok((saw_cli_call, violations))
}

fn scan_source_crate_paths(path: &Path, stripped_source: &str) -> (bool, Vec<String>) {
    let mut saw_cli_call = false;
    let mut violations = Vec::new();
    for (index, raw_line) in stripped_source.lines().enumerate() {
        let line = raw_line.trim();
        let mut offset = 0usize;
        while let Some(rel_pos) = line[offset..].find(CRATE_NAME) {
            let pos = offset + rel_pos;
            let end = pos + CRATE_NAME.len();
            let prev = line[..pos].chars().next_back();
            let next = line[end..].chars().next();
            let boundary_before =
                prev.is_none_or(|character| !is_ident_char(character) && character != '.');
            let boundary_after = next.is_none_or(|character| !is_ident_char(character));
            if boundary_before && boundary_after {
                let after = line[end..].trim_start();
                if let Some(after_colons) = after.strip_prefix("::")
                    && after_colons.trim_start().starts_with("cli::")
                {
                    saw_cli_call = true;
                } else {
                    violations.push(format!("{}:{}: {line}", path.display(), index + 1));
                }
            }
            offset = end;
        }
    }
    (saw_cli_call, violations)
}

const fn is_ident_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

fn strip_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;
    let mut block_depth = 0usize;

    while cursor < bytes.len() {
        if block_depth > 0 {
            if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
                block_depth += 1;
                out.push_str("  ");
                cursor += 2;
            } else if bytes[cursor] == b'*' && bytes.get(cursor + 1) == Some(&b'/') {
                block_depth -= 1;
                out.push_str("  ");
                cursor += 2;
            } else if bytes[cursor] == b'\n' {
                out.push('\n');
                cursor += 1;
            } else {
                out.push(' ');
                cursor += 1;
            }
            continue;
        }
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'/') {
            while cursor < bytes.len() && bytes[cursor] != b'\n' {
                cursor += 1;
            }
            continue;
        }
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
            block_depth = 1;
            out.push_str("  ");
            cursor += 2;
            continue;
        }
        if let Some(raw_end) = skip_raw_string(bytes, cursor, &mut out) {
            cursor = raw_end;
            continue;
        }
        if let Some(char_end) = skip_char_literal(source, cursor, &mut out) {
            cursor = char_end;
            continue;
        }
        if bytes[cursor] == b'"' {
            out.push(' ');
            cursor += 1;
            while cursor < bytes.len() {
                if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
                    out.push(' ');
                    if bytes[cursor + 1] == b'\n' {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                    cursor += 2;
                    continue;
                }
                let current = bytes[cursor];
                out.push(if current == b'\n' { '\n' } else { ' ' });
                cursor += 1;
                if current == b'"' {
                    break;
                }
            }
            continue;
        }
        if let Some(character) = source[cursor..].chars().next() {
            out.push(character);
            cursor += character.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn skip_raw_string(bytes: &[u8], start: usize, out: &mut String) -> Option<usize> {
    let prefix_len = match (bytes[start], bytes.get(start + 1)) {
        (b'r', _) => 1,
        (b'b' | b'c', Some(&b'r')) => 2,
        _ => return None,
    };
    if start > 0 && is_ident_char(bytes[start - 1] as char) {
        return None;
    }
    let mut cursor = start + prefix_len;
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;
    for _ in start..cursor {
        out.push(' ');
    }
    while cursor < bytes.len() {
        let current = bytes[cursor];
        out.push(if current == b'\n' { '\n' } else { ' ' });
        cursor += 1;
        if current == b'"'
            && bytes
                .get(cursor..cursor + hashes)
                .is_some_and(|slice| slice.iter().all(|byte| *byte == b'#'))
        {
            for _ in 0..hashes {
                out.push(' ');
            }
            cursor += hashes;
            break;
        }
    }
    Some(cursor)
}

fn skip_char_literal(source: &str, start: usize, out: &mut String) -> Option<usize> {
    let bytes = source.as_bytes();
    let quote_pos = match (bytes[start], bytes.get(start + 1)) {
        (b'\'', _) => start,
        (b'b', Some(&b'\'')) if start == 0 || !is_ident_char(bytes[start - 1] as char) => start + 1,
        _ => return None,
    };
    let mut cursor = quote_pos + 1;
    let first = *bytes.get(cursor)?;
    if first == b'\\' {
        cursor += 1;
        let escaped = *bytes.get(cursor)?;
        match escaped {
            b'x' => cursor += 3,
            b'u' if bytes.get(cursor + 1) == Some(&b'{') => {
                cursor += 2;
                let close = bytes.get(cursor..)?.iter().position(|byte| *byte == b'}')?;
                let inner = bytes.get(cursor..cursor + close)?;
                if !inner.first().is_some_and(u8::is_ascii_hexdigit) {
                    return None;
                }
                let mut hex_digits = 0usize;
                for &byte in inner {
                    if byte == b'_' {
                        continue;
                    }
                    if !byte.is_ascii_hexdigit() {
                        return None;
                    }
                    hex_digits += 1;
                }
                if hex_digits == 0 || hex_digits > 6 {
                    return None;
                }
                cursor += close + 1;
            }
            _ => cursor += 1,
        }
    } else if first == b'\'' || first == b'\n' || first == b'\r' {
        return None;
    } else {
        let character = source.get(cursor..)?.chars().next()?;
        cursor += character.len_utf8();
    }
    if bytes.get(cursor) != Some(&b'\'') {
        return None;
    }
    let end = cursor + 1;
    for _ in start..end {
        out.push(' ');
    }
    Some(end)
}

fn pascal_to_snake(name: &str) -> String {
    let mut snake = String::with_capacity(name.len() + 4);
    for (index, character) in name.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                snake.push('_');
            }
            snake.push(character.to_ascii_lowercase());
        } else {
            snake.push(character);
        }
    }
    snake
}

fn component_root_path(src_dir: &Path, variant_name: &str) -> PathBuf {
    if variant_name == "Bin" {
        src_dir.join("bin").join("cohabity.rs")
    } else {
        src_dir.join(format!("{}.rs", pascal_to_snake(variant_name)))
    }
}

fn collect_missing_declarations(src_dir: &Path) -> Vec<String> {
    ArchitectureComponent::all()
        .iter()
        .filter_map(|component| {
            let variant_name = component.as_str();
            let root_path = component_root_path(src_dir, variant_name);
            let content = match fs::read_to_string(&root_path) {
                Ok(text) => strip_comments_and_strings(&text),
                Err(io_error) => {
                    return Some(format!(
                        "missing root file {} for component {variant_name}: {io_error}",
                        root_path.display()
                    ));
                }
            };
            let direct_decl = format!("architecture_component!({variant_name});");
            let qualified_decl = format!("{CRATE_NAME}::architecture_component!({variant_name});");
            let declared = content.lines().any(|line| {
                let trimmed = line.trim();
                trimmed == direct_decl || trimmed == qualified_decl
            });
            (!declared).then(|| format!("{} must declare {direct_decl}", root_path.display()))
        })
        .collect()
}

fn collect_expected_library_stems() -> BTreeSet<String> {
    ArchitectureComponent::all()
        .iter()
        .map(|component| component.as_str())
        .filter(|variant_name| *variant_name != "Bin")
        .map(pascal_to_snake)
        .collect()
}

fn collect_actual_library_stems(src_dir: &Path) -> io::Result<BTreeSet<String>> {
    let mut stems = BTreeSet::new();
    for entry in fs::read_dir(src_dir)? {
        let path = entry?.path();
        if path.is_dir() {
            if path.join("mod.rs").is_file()
                && let Some(name) = path.file_name().and_then(|value| value.to_str())
                && name != "bin"
            {
                stems.insert(name.to_owned());
            }
            continue;
        }
        if path.extension().and_then(|extension| extension.to_str()) == Some("rs")
            && let Some(stem) = path.file_stem().and_then(|value| value.to_str())
            && stem != "lib"
        {
            stems.insert(stem.to_owned());
        }
    }
    Ok(stems)
}
