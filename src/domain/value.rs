//! Canonical structured tree representation with sound cross-format numeric equivalence.

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};

const LOWER_EXACT_FLOAT_BOUND: f64 = -9_223_372_036_854_775_808.0;
const UPPER_EXCLUSIVE_FLOAT_BOUND: f64 = 18_446_744_073_709_551_616.0;
const INT_HASH_DISCRIMINANT: u8 = 2;
const FLOAT_HASH_DISCRIMINANT: u8 = 3;
const TEMPORAL_OFFSET_DATETIME: &str = "offset_datetime";
const TEMPORAL_LOCAL_DATETIME: &str = "local_datetime";
const TEMPORAL_LOCAL_DATE: &str = "local_date";
const TEMPORAL_LOCAL_TIME: &str = "local_time";

/// Total sign-partitioned view of an [`IntVal`] for infallible serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntRepr {
    /// Strictly negative signed 64-bit integer (`i64::MIN..=-1`).
    Negative(i64),
    /// Non-negative unsigned 64-bit integer (`0..=u64::MAX`).
    NonNegative(u64),
}

/// Exact 64-bit integer spanning `i64::MIN..=u64::MAX` without signed/unsigned overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntVal(IntRepr);

impl IntVal {
    /// Wraps a signed 64-bit integer, canonicalizing non-negative values into `u64`.
    #[must_use]
    pub const fn from_i64(value: i64) -> Self {
        if value < 0 {
            Self(IntRepr::Negative(value))
        } else {
            #[expect(clippy::cast_sign_loss, reason = "value is checked non-negative above")]
            Self(IntRepr::NonNegative(value as u64))
        }
    }

    /// Wraps an unsigned 64-bit integer.
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self(IntRepr::NonNegative(value))
    }

    /// Returns the total sign-partitioned representation (`Negative(i64)` or `NonNegative(u64)`).
    #[must_use]
    pub const fn to_repr(self) -> IntRepr {
        self.0
    }

    /// Returns the underlying integer inside `i64::MIN..=u64::MAX`.
    #[must_use]
    pub const fn as_i128(self) -> i128 {
        match self.0 {
            IntRepr::Negative(value) => value as i128,
            IntRepr::NonNegative(value) => value as i128,
        }
    }
}

impl fmt::Display for IntVal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            IntRepr::Negative(value) => write!(formatter, "{value}"),
            IntRepr::NonNegative(value) => write!(formatter, "{value}"),
        }
    }
}

/// Finite IEEE-754 double-precision float with `-0.0` canonicalized to `+0.0`.
#[derive(Debug, Clone, Copy)]
pub struct FiniteF64(f64);

impl FiniteF64 {
    /// Constructs a [`FiniteF64`], rejecting `NaN` and `±Infinity` and normalizing `-0.0`.
    #[must_use]
    pub fn new(raw: f64) -> Option<Self> {
        if !raw.is_finite() {
            return None;
        }
        let canonical = if raw == 0.0 { 0.0 } else { raw };
        Some(Self(canonical))
    }

    /// Returns the finite canonical `f64` value.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }

    /// Converts whole finite floats strictly inside `[-2^63, 2^64)` into an exact `i128`.
    #[must_use]
    pub fn to_exact_i128(self) -> Option<i128> {
        if self.0.fract() == 0.0
            && (LOWER_EXACT_FLOAT_BOUND..UPPER_EXCLUSIVE_FLOAT_BOUND).contains(&self.0)
        {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "value is pre-checked as integral within [-2^63, 2^64)"
            )]
            Some(self.0 as i128)
        } else {
            None
        }
    }
}

impl PartialEq for FiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for FiniteF64 {}

impl Hash for FiniteF64 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

impl fmt::Display for FiniteF64 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Kind discriminator for native TOML temporal values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TemporalKind {
    /// RFC 3339 date and time with UTC offset.
    OffsetDateTime,
    /// Local date and time without offset.
    LocalDateTime,
    /// Calendar date without time or offset.
    LocalDate,
    /// Wall-clock time without date or offset.
    LocalTime,
}

impl TemporalKind {
    /// Parses a serialized temporal kind label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            TEMPORAL_OFFSET_DATETIME => Some(Self::OffsetDateTime),
            TEMPORAL_LOCAL_DATETIME => Some(Self::LocalDateTime),
            TEMPORAL_LOCAL_DATE => Some(Self::LocalDate),
            TEMPORAL_LOCAL_TIME => Some(Self::LocalTime),
            _ => None,
        }
    }

    /// Returns the wire string representation for serialized baseline records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OffsetDateTime => TEMPORAL_OFFSET_DATETIME,
            Self::LocalDateTime => TEMPORAL_LOCAL_DATETIME,
            Self::LocalDate => TEMPORAL_LOCAL_DATE,
            Self::LocalTime => TEMPORAL_LOCAL_TIME,
        }
    }
}

/// Pure domain representation of a TOML native temporal value without external crate types.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Temporal {
    kind: TemporalKind,
    raw: String,
}

impl Temporal {
    /// Wraps a TOML temporal kind and canonical raw string representation.
    #[must_use]
    pub const fn new(kind: TemporalKind, raw: String) -> Self {
        Self { kind, raw }
    }

    /// Returns the temporal subtype discriminator.
    #[must_use]
    pub const fn kind(&self) -> TemporalKind {
        self.kind
    }

    /// Returns the raw formatted temporal literal.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for Temporal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

/// Format-agnostic structured data tree used for 3-way projection, grafting, and diffing.
#[derive(Debug, Clone)]
pub enum Val {
    /// Null scalar.
    Null,
    /// Boolean scalar (strictly distinct from numeric scalars).
    Bool(bool),
    /// Exact integer inside `i64::MIN..=u64::MAX`.
    Int(IntVal),
    /// Canonical finite floating-point scalar.
    Float(FiniteF64),
    /// UTF-8 string scalar.
    String(String),
    /// Native TOML temporal value (never equal to plain strings).
    Datetime(Temporal),
    /// Ordered sequence of nested values.
    Array(Vec<Self>),
    /// Deterministic key-sorted mapping of nested values.
    Map(BTreeMap<String, Self>),
}

impl Val {
    /// Returns `true` when this value is a non-null scalar permitted inside a `setPaths` array.
    #[must_use]
    pub const fn is_set_scalar(&self) -> bool {
        matches!(
            self,
            Self::Bool(_) | Self::Int(_) | Self::Float(_) | Self::String(_) | Self::Datetime(_)
        )
    }
}

#[cfg(test)]
impl Val {
    /// Computes maximum nesting depth (`1` for scalars, `1 + max(children)` for containers).
    #[must_use]
    pub fn nesting_depth(&self) -> usize {
        match self {
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::String(_)
            | Self::Datetime(_) => 1,
            Self::Array(items) => 1 + items.iter().map(Self::nesting_depth).max().unwrap_or(0),
            Self::Map(entries) => 1 + entries.values().map(Self::nesting_depth).max().unwrap_or(0),
        }
    }

    /// Computes total value node count across the tree.
    #[must_use]
    pub fn node_count(&self) -> usize {
        match self {
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::String(_)
            | Self::Datetime(_) => 1,
            Self::Array(items) => 1 + items.iter().map(Self::node_count).sum::<usize>(),
            Self::Map(entries) => 1 + entries.values().map(Self::node_count).sum::<usize>(),
        }
    }
}

impl PartialEq for Val {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(left), Self::Bool(right)) => left == right,
            (Self::Int(left), Self::Int(right)) => left == right,
            (Self::Float(left), Self::Float(right)) => left == right,
            (Self::Int(int_val), Self::Float(float_val))
            | (Self::Float(float_val), Self::Int(int_val)) => {
                float_val.to_exact_i128() == Some(int_val.as_i128())
            }
            (Self::String(left), Self::String(right)) => left == right,
            (Self::Datetime(left), Self::Datetime(right)) => left == right,
            (Self::Array(left), Self::Array(right)) => left == right,
            (Self::Map(left), Self::Map(right)) => left == right,
            _ => false,
        }
    }
}

impl Eq for Val {}

impl Hash for Val {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Null => 0u8.hash(state),
            Self::Bool(value) => {
                1u8.hash(state);
                value.hash(state);
            }
            Self::Int(value) => {
                INT_HASH_DISCRIMINANT.hash(state);
                value.as_i128().hash(state);
            }
            Self::Float(value) => {
                if let Some(exact) = value.to_exact_i128() {
                    INT_HASH_DISCRIMINANT.hash(state);
                    exact.hash(state);
                } else {
                    FLOAT_HASH_DISCRIMINANT.hash(state);
                    value.hash(state);
                }
            }
            Self::String(value) => {
                4u8.hash(state);
                value.hash(state);
            }
            Self::Array(items) => {
                5u8.hash(state);
                items.hash(state);
            }
            Self::Map(entries) => {
                6u8.hash(state);
                entries.hash(state);
            }
            Self::Datetime(temporal) => {
                7u8.hash(state);
                temporal.hash(state);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    use super::*;

    fn hash_of(val: &Val) -> u64 {
        let mut hasher = DefaultHasher::new();
        val.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn zero_integer_equals_negative_zero_float_and_not_false() {
        let int_zero = Val::Int(IntVal::from_i64(0));
        let float_neg_zero = Val::Float(FiniteF64::new(-0.0).unwrap());
        let bool_false = Val::Bool(false);

        assert_eq!(int_zero, float_neg_zero);
        assert_eq!(hash_of(&int_zero), hash_of(&float_neg_zero));
        assert_ne!(int_zero, bool_false);
    }

    #[test]
    fn i64_max_boundary_does_not_alias_two_to_sixty_three() {
        let i64_max = Val::Int(IntVal::from_i64(i64::MAX));
        let float_2_63 = Val::Float(FiniteF64::new(9_223_372_036_854_775_808.0).unwrap());
        let u64_2_63 = Val::Int(IntVal::from_u64(1u64 << 63));

        assert_ne!(i64_max, float_2_63);
        assert_eq!(u64_2_63, float_2_63);
        assert_eq!(hash_of(&u64_2_63), hash_of(&float_2_63));
    }

    #[test]
    fn i64_minimum_equals_exact_float_with_matching_hash() {
        let lowest_signed = Val::Int(IntVal::from_i64(i64::MIN));
        let lowest_exact = Val::Float(FiniteF64::new(LOWER_EXACT_FLOAT_BOUND).unwrap());

        assert_eq!(lowest_signed, lowest_exact);
        assert_eq!(hash_of(&lowest_signed), hash_of(&lowest_exact));
    }

    #[test]
    fn finite_f64_rejects_non_finite_values() {
        assert!(FiniteF64::new(f64::NAN).is_none());
        assert!(FiniteF64::new(f64::INFINITY).is_none());
        assert!(FiniteF64::new(f64::NEG_INFINITY).is_none());
        assert!(FiniteF64::new(1.5).is_some());
    }

    #[test]
    fn int_val_canonicalizes_non_negative_signed_and_unsigned_boundaries() {
        let zero_signed = IntVal::from_i64(0);
        let zero_unsigned = IntVal::from_u64(0);
        let max_signed = IntVal::from_i64(i64::MAX);
        let max_unsigned = IntVal::from_u64(i64::MAX as u64);

        assert_eq!(zero_signed, zero_unsigned);
        assert_eq!(
            hash_of(&Val::Int(zero_signed)),
            hash_of(&Val::Int(zero_unsigned))
        );
        assert_eq!(max_signed, max_unsigned);
        assert_eq!(IntVal::from_i64(-1).to_repr(), IntRepr::Negative(-1));
    }

    #[test]
    fn temporal_values_stay_distinct_from_plain_strings() {
        let timestamp = Val::Datetime(Temporal::new(
            TemporalKind::LocalDate,
            "2026-11-30".to_owned(),
        ));
        let plain_string = Val::String("2026-11-30".to_owned());

        assert_ne!(timestamp, plain_string);
        assert_eq!(timestamp, timestamp.clone());
        assert_ne!(hash_of(&timestamp), hash_of(&plain_string));
    }
}
