//! `TOML v1.0.0` bounded parser and canonical table emitter preserving native temporal values.

use std::collections::BTreeMap;

use toml_parser::decoder::Encoding;
use toml_parser::parser::{EventReceiver, parse_document};
use toml_parser::{ErrorSink, Source, Span};

use crate::domain::{FiniteF64, IntRepr, IntVal, Temporal, TemporalKind, Val};

use super::{CodecError, MAX_NESTING_DEPTH, MAX_VALUE_NODES, ParseBudget, line_column_at};

const FORMAT_LABEL: &str = "TOML";
const ROOT_MUST_BE_MAPPING_ERROR: &str = "TOML document root must be a mapping";
const INVALID_TEMPORAL_ERROR: &str = "invalid TOML temporal value";

/// Parses strict `TOML v1.0.0` under depth/node bounds and zero-snippet error reporting.
pub fn parse(raw: &str) -> Result<Val, CodecError> {
    check_toml_streaming_budget(raw, MAX_NESTING_DEPTH, MAX_VALUE_NODES)?;
    let table: toml::Table = toml::from_str(raw).map_err(|error| format_toml_error(&error, raw))?;
    let mut budget = ParseBudget::new(FORMAT_LABEL, MAX_NESTING_DEPTH, MAX_VALUE_NODES);
    let max_depth = budget.max_depth();
    toml_value_to_val(toml::Value::Table(table), max_depth, &mut budget)
}

/// Emits a `Val::Map` as pretty `TOML` terminated by `\n`, rejecting `null` and non-`i64` ints.
pub fn emit(value: &Val) -> Result<String, CodecError> {
    let Val::Map(entries) = value else {
        return Err(CodecError::Serialize(ROOT_MUST_BE_MAPPING_ERROR.to_owned()));
    };
    let table = map_to_toml_table(entries)?;
    let mut rendered = toml::to_string_pretty(&table)
        .map_err(|error| CodecError::Serialize(format!("TOML serialization failed: {error}")))?;
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

/// Parses a raw TOML temporal literal into a canonical [`Temporal`] value.
pub(super) fn parse_toml_datetime(raw: &str) -> Result<Temporal, CodecError> {
    let datetime: toml_datetime::Datetime = raw
        .parse()
        .map_err(|_| CodecError::Parse(INVALID_TEMPORAL_ERROR.to_owned()))?;
    toml_datetime_to_domain(&datetime)
}

fn toml_value_to_val(
    value: toml::Value,
    remaining_depth: usize,
    budget: &mut ParseBudget,
) -> Result<Val, CodecError> {
    let child_depth = budget.enter(remaining_depth)?;
    match value {
        toml::Value::String(text) => Ok(Val::String(text)),
        toml::Value::Integer(signed) => Ok(Val::Int(IntVal::from_i64(signed))),
        toml::Value::Float(float_value) => FiniteF64::new(float_value)
            .map(Val::Float)
            .ok_or_else(|| CodecError::Parse("non-finite TOML float is not allowed".to_owned())),
        toml::Value::Boolean(boolean) => Ok(Val::Bool(boolean)),
        toml::Value::Datetime(datetime) => Ok(Val::Datetime(toml_datetime_to_domain(&datetime)?)),
        toml::Value::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for item in items {
                converted.push(toml_value_to_val(item, child_depth, budget)?);
            }
            Ok(Val::Array(converted))
        }
        toml::Value::Table(table) => {
            let mut entries = BTreeMap::new();
            for (key, entry_value) in table {
                entries.insert(key, toml_value_to_val(entry_value, child_depth, budget)?);
            }
            Ok(Val::Map(entries))
        }
    }
}

fn toml_datetime_to_domain(datetime: &toml_datetime::Datetime) -> Result<Temporal, CodecError> {
    let kind = datetime_kind(datetime)?;
    Ok(Temporal::new(kind, datetime.to_string()))
}

fn datetime_kind(datetime: &toml_datetime::Datetime) -> Result<TemporalKind, CodecError> {
    match (
        datetime.date.is_some(),
        datetime.time.is_some(),
        datetime.offset.is_some(),
    ) {
        (true, true, true) => Ok(TemporalKind::OffsetDateTime),
        (true, true, false) => Ok(TemporalKind::LocalDateTime),
        (true, false, _) => Ok(TemporalKind::LocalDate),
        (false, true, _) => Ok(TemporalKind::LocalTime),
        (false, false, _) => Err(CodecError::Parse(INVALID_TEMPORAL_ERROR.to_owned())),
    }
}

fn val_to_toml_value(value: &Val) -> Result<toml::Value, CodecError> {
    match value {
        Val::Null => Err(CodecError::Serialize(
            "TOML does not support `null` values".to_owned(),
        )),
        Val::Bool(boolean) => Ok(toml::Value::Boolean(*boolean)),
        Val::Int(int_val) => {
            let signed = match int_val.to_repr() {
                IntRepr::Negative(negative) => negative,
                IntRepr::NonNegative(unsigned) => i64::try_from(unsigned).map_err(|_| {
                    CodecError::Serialize("integer exceeds TOML signed 64-bit range".to_owned())
                })?,
            };
            Ok(toml::Value::Integer(signed))
        }
        Val::Float(float_value) => Ok(toml::Value::Float(float_value.get())),
        Val::Datetime(temporal) => {
            let parsed = temporal
                .as_str()
                .parse::<toml_datetime::Datetime>()
                .map_err(|_| CodecError::Serialize("invalid TOML temporal literal".to_owned()))?;
            Ok(toml::Value::Datetime(parsed))
        }
        Val::String(text) => Ok(toml::Value::String(text.clone())),
        Val::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for item in items {
                converted.push(val_to_toml_value(item)?);
            }
            Ok(toml::Value::Array(converted))
        }
        Val::Map(entries) => Ok(toml::Value::Table(map_to_toml_table(entries)?)),
    }
}

fn map_to_toml_table(entries: &BTreeMap<String, Val>) -> Result<toml::Table, CodecError> {
    let mut table = toml::Table::new();
    for (key, entry_value) in entries {
        table.insert(key.clone(), val_to_toml_value(entry_value)?);
    }
    Ok(table)
}

/// Enforces combined TOML nesting depth and a sound per-header/value lower bound on value nodes
/// before calling `toml::from_str`, preventing multiplicative recursion stack overflows and
/// flat-table/array AST memory amplification.
fn check_toml_streaming_budget(
    raw: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<(), CodecError> {
    let source = Source::new(raw);
    let tokens: Vec<_> = source.lex().collect();
    let mut guard = TomlBudgetGuard::new(max_depth, max_nodes);
    parse_document(&tokens, &mut guard, &mut ());
    match guard.limit_error {
        None => Ok(()),
        Some(TomlLimitError::Depth) => Err(CodecError::Parse(format!(
            "{FORMAT_LABEL} nesting depth exceeds maximum allowed limit ({max_depth})"
        ))),
        Some(TomlLimitError::Nodes) => Err(CodecError::Parse(format!(
            "{FORMAT_LABEL} value node count exceeds maximum allowed limit ({max_nodes})"
        ))),
    }
}

struct TomlBudgetGuard {
    max_depth: usize,
    max_nodes: usize,
    section_depth: usize,
    value_nodes: usize,
    header: Option<ActiveHeader>,
    frames: Vec<ContainerFrame>,
    pending_keys: usize,
    limit_error: Option<TomlLimitError>,
}

impl TomlBudgetGuard {
    const fn new(max_depth: usize, max_nodes: usize) -> Self {
        Self {
            max_depth,
            max_nodes,
            section_depth: 1,
            value_nodes: 1,
            header: None,
            frames: Vec::new(),
            pending_keys: 0,
            limit_error: None,
        }
    }

    fn enter_container(&mut self, is_array: bool) -> bool {
        if !self.bump_node() {
            return false;
        }
        let depth = self.next_value_depth();
        if depth > self.max_depth {
            self.limit_error = Some(TomlLimitError::Depth);
            return false;
        }
        let frame = if is_array {
            ContainerFrame::Array(depth)
        } else {
            ContainerFrame::InlineTable(depth)
        };
        self.frames.push(frame);
        true
    }

    const fn bump_node(&mut self) -> bool {
        if self.limit_error.is_some() {
            return false;
        }
        self.value_nodes = self.value_nodes.saturating_add(1);
        if self.value_nodes > self.max_nodes {
            self.limit_error = Some(TomlLimitError::Nodes);
            return false;
        }
        true
    }

    fn next_value_depth(&mut self) -> usize {
        let delta = match self.frames.last() {
            Some(ContainerFrame::Array(_)) => 1,
            Some(ContainerFrame::InlineTable(_)) | None => {
                let keys = self.pending_keys.max(1);
                self.pending_keys = 0;
                keys
            }
        };
        self.current_depth().saturating_add(delta)
    }

    fn current_depth(&self) -> usize {
        match self.frames.last() {
            Some(ContainerFrame::Array(depth) | ContainerFrame::InlineTable(depth)) => *depth,
            None => self.section_depth,
        }
    }
}

impl EventReceiver for TomlBudgetGuard {
    fn std_table_open(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.bump_node() {
            self.pending_keys = 0;
            self.header = Some(ActiveHeader {
                kind: HeaderKind::Standard,
                keys: 0,
            });
        }
    }

    fn std_table_close(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.limit_error.is_none()
            && let Some(ActiveHeader {
                kind: HeaderKind::Standard,
                keys,
            }) = self.header.take()
        {
            self.section_depth = 1usize.saturating_add(keys);
            if self.section_depth > self.max_depth {
                self.limit_error = Some(TomlLimitError::Depth);
            }
        }
    }

    fn array_table_open(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.bump_node() {
            self.pending_keys = 0;
            self.header = Some(ActiveHeader {
                kind: HeaderKind::Array,
                keys: 0,
            });
        }
    }

    fn array_table_close(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.limit_error.is_none()
            && let Some(ActiveHeader {
                kind: HeaderKind::Array,
                keys,
            }) = self.header.take()
        {
            self.section_depth = 2usize.saturating_add(keys);
            if self.section_depth > self.max_depth {
                self.limit_error = Some(TomlLimitError::Depth);
            }
        }
    }

    fn inline_table_open(&mut self, _span: Span, _error: &mut dyn ErrorSink) -> bool {
        self.enter_container(false)
    }

    fn inline_table_close(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.limit_error.is_none() {
            self.pending_keys = 0;
            self.frames.pop();
        }
    }

    fn array_open(&mut self, _span: Span, _error: &mut dyn ErrorSink) -> bool {
        self.enter_container(true)
    }

    fn array_close(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.limit_error.is_none() {
            self.frames.pop();
        }
    }

    fn simple_key(&mut self, _span: Span, _kind: Option<Encoding>, _error: &mut dyn ErrorSink) {
        if self.limit_error.is_some() {
            return;
        }
        if let Some(active) = &mut self.header {
            active.keys = active.keys.saturating_add(1);
            if 1usize.saturating_add(active.keys) > self.max_depth {
                self.limit_error = Some(TomlLimitError::Depth);
            }
            return;
        }
        self.pending_keys = self.pending_keys.saturating_add(1);
        if self.current_depth().saturating_add(self.pending_keys) > self.max_depth {
            self.limit_error = Some(TomlLimitError::Depth);
        }
    }

    fn scalar(&mut self, _span: Span, _kind: Option<Encoding>, _error: &mut dyn ErrorSink) {
        if !self.bump_node() {
            return;
        }
        if self.next_value_depth() > self.max_depth {
            self.limit_error = Some(TomlLimitError::Depth);
        }
    }

    fn value_sep(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.limit_error.is_none() {
            self.pending_keys = 0;
        }
    }

    fn newline(&mut self, _span: Span, _error: &mut dyn ErrorSink) {
        if self.limit_error.is_none() && self.frames.is_empty() {
            self.pending_keys = 0;
            self.header = None;
        }
    }
}

#[derive(Clone, Copy)]
enum TomlLimitError {
    Depth,
    Nodes,
}

#[derive(Clone, Copy)]
struct ActiveHeader {
    kind: HeaderKind,
    keys: usize,
}

#[derive(Clone, Copy)]
enum HeaderKind {
    Standard,
    Array,
}

#[derive(Clone, Copy)]
enum ContainerFrame {
    Array(usize),
    InlineTable(usize),
}

fn format_toml_error(error: &toml::de::Error, source: &str) -> CodecError {
    if let Some(span) = error.span() {
        let loc = line_column_at(source, span.start);
        return CodecError::Parse(format!(
            "invalid TOML syntax at line {} column {}",
            loc.line, loc.column
        ));
    }
    CodecError::Parse("invalid TOML syntax".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_all_four_native_temporal_variants_from_plain_strings() {
        let parsed = parse(concat!(
            "odt = 2026-11-30T10:15:00Z\n",
            "ldt = 2026-11-30T10:15:00\n",
            "ld = 2026-11-30\n",
            "lt = 10:15:00\n",
            "str = \"2026-11-30\"\n",
        ))
        .unwrap();
        let Val::Map(entries) = &parsed else {
            panic!("expected map");
        };
        assert_ne!(entries.get("ld"), entries.get("str"));
        assert!(matches!(
            entries.get("odt"),
            Some(Val::Datetime(temporal)) if temporal.kind() == TemporalKind::OffsetDateTime
        ));
        assert!(matches!(
            entries.get("lt"),
            Some(Val::Datetime(temporal)) if temporal.kind() == TemporalKind::LocalTime
        ));
        assert_eq!(parse(&emit(&parsed).unwrap()).unwrap(), parsed);
    }

    #[test]
    fn parses_zero_byte_toml_and_rejects_null_on_emit() {
        let with_null = Val::Map(BTreeMap::from([("k".to_owned(), Val::Null)]));
        let empty = parse("").unwrap();

        assert_eq!(empty, Val::Map(BTreeMap::new()));
        assert!(emit(&with_null).is_err());
    }

    #[test]
    fn rejects_deep_nesting_dotted_chains_and_hides_secret_tokens_in_errors() {
        let deep_inline = format!("v = {}{}", "[".repeat(5_000), "]".repeat(5_000));
        let deep_tables = format!("v = {}1{}", "{ a = ".repeat(5_000), " }".repeat(5_000));
        let dotted_5000 = format!(
            "{} = 1\n",
            (0..5_000)
                .map(|index| format!("k{index}"))
                .collect::<Vec<_>>()
                .join(".")
        );
        let error_text = parse("k = secretValueWithoutQuotes")
            .unwrap_err()
            .to_string();

        assert!(parse(&deep_inline).is_err());
        assert!(parse(&deep_tables).is_err());
        assert!(parse(&dotted_5000).is_err());
        assert!(!error_text.contains("secretValueWithoutQuotes"));
    }

    #[test]
    fn isolates_sibling_inline_depths_and_rejects_nested_combined_depth() {
        let sibling_dotted = format!(
            "tbl = {{ {} = 1, {} = 2 }}\n",
            (0..35)
                .map(|index| format!("a{index}"))
                .collect::<Vec<_>>()
                .join("."),
            (0..35)
                .map(|index| format!("b{index}"))
                .collect::<Vec<_>>()
                .join("."),
        );
        let nested_overflow = format!(
            "tbl = {{ {} = {{ {} = 1 }} }}\n",
            (0..35)
                .map(|index| format!("a{index}"))
                .collect::<Vec<_>>()
                .join("."),
            (0..35)
                .map(|index| format!("b{index}"))
                .collect::<Vec<_>>()
                .join("."),
        );

        assert!(parse(&sibling_dotted).is_ok());
        assert!(parse(&nested_overflow).is_err());
    }

    #[test]
    fn rejects_multiplicative_inline_table_and_dotted_key_recursion_bomb() {
        let dotted = (0..80)
            .map(|index| format!("k{index}"))
            .collect::<Vec<_>>()
            .join(".");
        let open = format!("{{ {dotted} = ").repeat(80);
        let close = " }".repeat(80);
        let doc = format!("[{dotted}]\nroot = {open}1{close}\n");
        let headerless_doc = format!("root = {open}1{close}\n");

        let with_header = parse(&doc).unwrap_err();
        let headerless = parse(&headerless_doc).unwrap_err();

        assert!(with_header.to_string().contains("nesting depth"));
        assert!(headerless.to_string().contains("nesting depth"));
    }

    #[test]
    fn enforces_node_budget_before_table_materialization_and_resets_unclosed_header() {
        use std::fmt::Write as _;

        let oversized = format!("a = [0{}]\n", ",0".repeat(MAX_VALUE_NODES));
        let unclosed_header = (0..70).fold(String::from("[a\n"), |mut out, index| {
            let _ = writeln!(out, "k{index} = 1");
            out
        });

        let node_error = parse(&oversized).unwrap_err().to_string();
        let syntax_error = parse(&unclosed_header).unwrap_err().to_string();

        assert!(node_error.contains("value node count"));
        assert!(syntax_error.contains("invalid TOML syntax"));
    }
}
