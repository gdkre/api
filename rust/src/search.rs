//! Byte-signature parsing and search models shared by the GDK API, CLI, and desktop app.
//!
//! Patterns can be written in two styles:
//!
//! - IDA style: `48 8B 05 ?? ?? ?? ?? 48 85 C0` (packed hex such as `488B05????4885C0` also works).
//! - Code style: `{ 0x48, 0x8B, 0x05, ?? }`, `[0x48, 0x8B]`, or an escaped byte string such as
//!   `"\x48\x8B\x05\x??"`.
//!
//! Both styles support full wildcards (`?`, `??`, `*`, `**`) and nibble masks (`?0`, `4?`).
//! An explicit mask can be supplied alongside the pattern: each mask byte uses `1` bits for the
//! nibbles that must match (`FF` exact byte, `0F` low nibble only, `F0` high nibble only, `00`
//! wildcard).

use serde::{Deserialize, Serialize};

/// Default number of hits returned by a byte search when no limit is given.
pub const DEFAULT_MAX_HITS: usize = 1000;
/// Largest hit limit accepted by a byte search.
pub const MAX_MAX_HITS: usize = 10_000;
/// Largest byte pattern accepted by [`BytePattern`].
pub const MAX_PATTERN_BYTES: usize = 4096;

/// One masked byte atom: matches when `(byte & mask) == (value & mask)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BytePatternAtom {
    /// Expected byte value (bits where `mask` is `0` are ignored).
    pub value: u8,
    /// Bitmask of bits that must match (`1` = required, `0` = wildcard).
    pub mask: u8,
}

impl BytePatternAtom {
    /// Creates an atom that matches one exact byte value.
    #[must_use]
    pub const fn exact(value: u8) -> Self {
        Self { value, mask: 0xFF }
    }

    /// Creates an atom that matches any byte.
    #[must_use]
    pub const fn wildcard() -> Self {
        Self { value: 0, mask: 0 }
    }

    /// Returns `true` when `byte` satisfies this atom's mask.
    #[inline]
    #[must_use]
    pub const fn matches(&self, byte: u8) -> bool {
        (byte & self.mask) == (self.value & self.mask)
    }
}

/// How a byte pattern string should be interpreted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BytePatternFormat {
    /// Detect the style from the input: IDA style by default, code style for byte arrays and
    /// escaped byte strings.
    #[default]
    Auto,
    /// IDA style: space-separated hex bytes and wildcards, or a packed hex string.
    Ida,
    /// Code style: `{ 0x48, 0x8B, ?? }`, `[0x48, 0x8B]`, or `"\x48\x8B\x??"`.
    Code,
}

/// A parsed byte signature: one masked atom per byte to match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BytePattern {
    atoms: Vec<BytePatternAtom>,
}

impl BytePattern {
    /// Parses `input`, auto-detecting IDA style or code style.
    ///
    /// # Errors
    ///
    /// Returns an error description if `input` is empty, exceeds [`MAX_PATTERN_BYTES`], or
    /// contains malformed tokens or escapes.
    pub fn parse(input: &str) -> Result<Self, String> {
        Self::parse_with_format(input, BytePatternFormat::Auto)
    }

    /// Parses `input` using an explicit [`BytePatternFormat`].
    ///
    /// # Errors
    ///
    /// Returns an error description if `input` is empty, exceeds [`MAX_PATTERN_BYTES`], or does
    /// not conform to `format`.
    pub fn parse_with_format(input: &str, format: BytePatternFormat) -> Result<Self, String> {
        let atoms = match format {
            BytePatternFormat::Ida => parse_ida(input)?,
            BytePatternFormat::Code => parse_code(input)?,
            BytePatternFormat::Auto => parse_auto(input)?,
        };
        validate_pattern_len(atoms.len())?;
        Ok(Self { atoms })
    }

    /// Parses `input` (auto-detected style) and applies an explicit byte mask.
    ///
    /// The mask uses one byte per pattern byte: `FF` requires an exact match, `0F` compares the
    /// low nibble, `F0` compares the high nibble, and `00` (or `?`/`??`) is a wildcard. Nibble
    /// digits may also be wildcards (`F?` == `F0`, `?F` == `0F`).
    ///
    /// # Errors
    ///
    /// Returns an error description if `input` or `mask` is invalid, or if their byte lengths
    /// differ.
    pub fn parse_with_mask(input: &str, mask: &str) -> Result<Self, String> {
        Self::parse_with_mask_and_format(input, mask, BytePatternFormat::Auto)
    }

    /// Parses `input` using an explicit format and applies an explicit byte mask.
    ///
    /// # Errors
    ///
    /// Returns an error description if `input` or `mask` is invalid, or if their byte lengths
    /// differ.
    pub fn parse_with_mask_and_format(
        input: &str,
        mask: &str,
        format: BytePatternFormat,
    ) -> Result<Self, String> {
        let mut pattern = Self::parse_with_format(input, format)?;
        let masks = parse_mask(mask)?;
        if masks.len() != pattern.atoms.len() {
            return Err(format!(
                "mask has {} byte(s) but the pattern has {}",
                masks.len(),
                pattern.atoms.len()
            ));
        }
        for (atom, mask_bits) in pattern.atoms.iter_mut().zip(masks) {
            atom.mask &= mask_bits;
            atom.value &= atom.mask;
        }
        Ok(pattern)
    }

    /// Builds a pattern from raw bytes plus a per-byte bit mask (`1` bits must match).
    ///
    /// # Errors
    ///
    /// Returns an error description if `bytes` is empty, exceeds [`MAX_PATTERN_BYTES`], or differs
    /// in length from `mask`.
    pub fn from_bytes_and_mask(bytes: &[u8], mask: &[u8]) -> Result<Self, String> {
        validate_pattern_len(bytes.len())?;
        if bytes.len() != mask.len() {
            return Err(format!(
                "mask has {} byte(s) but the pattern has {}",
                mask.len(),
                bytes.len()
            ));
        }
        let atoms = bytes
            .iter()
            .zip(mask.iter())
            .map(|(&byte, &mask)| BytePatternAtom {
                value: byte & mask,
                mask,
            })
            .collect();
        Ok(Self { atoms })
    }

    /// Returns the parsed atoms, one per byte of the signature.
    #[must_use]
    pub fn atoms(&self) -> &[BytePatternAtom] {
        &self.atoms
    }

    /// Returns the number of bytes in the signature.
    #[must_use]
    pub fn len(&self) -> usize {
        self.atoms.len()
    }

    /// Returns `true` when the signature has no atoms.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.atoms.is_empty()
    }

    /// Returns `true` when the signature matches `bytes` starting at `offset`.
    #[must_use]
    pub fn matches_at(&self, bytes: &[u8], offset: usize) -> bool {
        let Some(end) = offset.checked_add(self.atoms.len()) else {
            return false;
        };
        let Some(window) = bytes.get(offset..end) else {
            return false;
        };
        self.atoms
            .iter()
            .zip(window.iter())
            .all(|(atom, &byte)| atom.matches(byte))
    }

    /// Returns every offset in `bytes` where the signature matches.
    ///
    /// Stops after `limit` hits; pass `0` to collect every match.
    #[must_use]
    pub fn find_all(&self, bytes: &[u8], limit: usize) -> Vec<usize> {
        let mut hits = Vec::new();
        let Some((&first, rest)) = self.atoms.split_first() else {
            return hits;
        };
        let len = self.atoms.len();
        if bytes.len() < len {
            return hits;
        }
        let last = bytes.len() - len;
        for offset in 0..=last {
            if !first.matches(bytes[offset]) {
                continue;
            }
            if rest
                .iter()
                .zip(&bytes[offset + 1..offset + len])
                .all(|(atom, &byte)| atom.matches(byte))
            {
                hits.push(offset);
                if limit > 0 && hits.len() >= limit {
                    break;
                }
            }
        }
        hits
    }
}

/// Options controlling a byte-signature search.
///
/// With no scope selected the whole binary is scanned. Scopes are mutually exclusive:
/// a virtual-address range (`start`/`end`), a named `section`, or a `module` name (the image's
/// file name for the whole binary, or a section name for compatibility).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ByteSearchOptions {
    /// Inclusive start virtual address of the range to scan.
    pub start: Option<u64>,
    /// Exclusive end virtual address of the range to scan.
    pub end: Option<u64>,
    /// Module name: the image's file name (scans the whole binary) or a section name.
    pub module: Option<String>,
    /// Section name to restrict the scan to (with or without a leading `.`).
    pub section: Option<String>,
    /// Explicitly request a whole-binary scan. Conflicts with the other scope fields.
    pub whole_binary: bool,
    /// Maximum number of hits to return; `0` selects [`DEFAULT_MAX_HITS`].
    pub max_hits: usize,
    /// How the pattern string is interpreted.
    pub format: BytePatternFormat,
    /// Optional explicit mask applied to the pattern (see [`BytePattern::parse_with_mask`]).
    pub mask: Option<String>,
}

impl ByteSearchOptions {
    /// Creates options that explicitly scan the whole binary with default limits.
    #[must_use]
    pub fn whole_binary() -> Self {
        Self {
            whole_binary: true,
            ..Self::default()
        }
    }

    /// Restricts the scan to the virtual-address range `[start, end)`.
    #[must_use]
    pub fn with_range(mut self, start: u64, end: u64) -> Self {
        self.start = Some(start);
        self.end = Some(end);
        self.whole_binary = false;
        self
    }

    /// Restricts the scan to addresses at or above `start`.
    #[must_use]
    pub fn with_start(mut self, start: u64) -> Self {
        self.start = Some(start);
        self.whole_binary = false;
        self
    }

    /// Restricts the scan to addresses below `end`.
    #[must_use]
    pub fn with_end(mut self, end: u64) -> Self {
        self.end = Some(end);
        self.whole_binary = false;
        self
    }

    /// Restricts the scan to a module (the image file name, or a section name).
    #[must_use]
    pub fn with_module(mut self, module: impl Into<String>) -> Self {
        self.module = Some(module.into());
        self.whole_binary = false;
        self
    }

    /// Restricts the scan to a named section.
    #[must_use]
    pub fn with_section(mut self, section: impl Into<String>) -> Self {
        self.section = Some(section.into());
        self.whole_binary = false;
        self
    }

    /// Sets the maximum number of hits returned.
    #[must_use]
    pub fn with_max_hits(mut self, max_hits: usize) -> Self {
        self.max_hits = max_hits;
        self
    }

    /// Applies an explicit mask to the pattern.
    #[must_use]
    pub fn with_mask(mut self, mask: impl Into<String>) -> Self {
        self.mask = Some(mask.into());
        self
    }

    /// Selects how the pattern string is interpreted.
    #[must_use]
    pub fn with_format(mut self, format: BytePatternFormat) -> Self {
        self.format = format;
        self
    }

    /// Returns the effective hit limit after defaults and upper bounds are applied.
    #[must_use]
    pub fn resolved_max_hits(&self) -> usize {
        if self.max_hits == 0 {
            DEFAULT_MAX_HITS
        } else {
            self.max_hits.min(MAX_MAX_HITS)
        }
    }
}

/// One byte-signature match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ByteSearchHit {
    /// Virtual address of the match.
    pub address: u64,
    /// Backing file offset of the match.
    pub file_offset: u64,
    /// Section that contains the match, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// Module that contains the match, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Function that contains the match, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// The matched bytes.
    #[serde(default)]
    pub bytes: Vec<u8>,
}

/// Result of a byte-signature search.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ByteSearchReport {
    /// Matches in ascending address order.
    pub hits: Vec<ByteSearchHit>,
    /// True when more matches existed than the hit limit allowed.
    pub truncated: bool,
    /// Number of bytes examined by the search.
    pub scanned_bytes: u64,
    /// Wall-clock search duration in milliseconds.
    pub elapsed_ms: u64,
}

fn validate_pattern_len(len: usize) -> Result<(), String> {
    if len == 0 {
        return Err("byte pattern is empty".to_string());
    }
    if len > MAX_PATTERN_BYTES {
        return Err(format!(
            "byte pattern is too long ({len} bytes, maximum {MAX_PATTERN_BYTES})"
        ));
    }
    Ok(())
}

fn parse_auto(input: &str) -> Result<Vec<BytePatternAtom>, String> {
    if looks_like_code(input) {
        parse_code(input).or_else(|code_err| parse_ida(input).map_err(|_| code_err))
    } else {
        parse_ida(input).or_else(|ida_err| parse_code(input).map_err(|_| ida_err))
    }
}

fn strip_hex_prefix(token: &str) -> &str {
    token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token)
}

fn parse_nibble(c: char) -> Option<u8> {
    c.to_digit(16).map(|d| d as u8)
}

fn is_wildcard_char(c: char) -> bool {
    matches!(c, '?' | '*')
}

fn is_wildcard_token(token: &str) -> bool {
    matches!(token, "?" | "??" | "*" | "**")
}

/// Parses a two-character hex-or-wildcard byte pair into a [`BytePatternAtom`].
fn parse_byte_pair(hi: char, lo: char, token: &str) -> Result<BytePatternAtom, String> {
    let (hi_value, hi_mask) = if is_wildcard_char(hi) {
        (0u8, 0x00u8)
    } else {
        let nibble = parse_nibble(hi).ok_or_else(|| format!("invalid hex nibble in `{token}`"))?;
        (nibble << 4, 0xF0u8)
    };
    let (lo_value, lo_mask) = if is_wildcard_char(lo) {
        (0u8, 0x00u8)
    } else {
        let nibble = parse_nibble(lo).ok_or_else(|| format!("invalid hex nibble in `{token}`"))?;
        (nibble, 0x0Fu8)
    };
    Ok(BytePatternAtom {
        value: hi_value | lo_value,
        mask: hi_mask | lo_mask,
    })
}

/// Parses a 1-2 character byte token: hex digits, `?`/`*` wildcards, or nibble masks.
fn parse_byte_token(token: &str) -> Result<BytePatternAtom, String> {
    let tok = token.trim();
    if tok.is_empty() {
        return Err("empty byte token".to_string());
    }
    if is_wildcard_token(tok) {
        return Ok(BytePatternAtom::wildcard());
    }
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return Err("empty byte token".to_string());
    };
    let Some(second) = chars.next() else {
        let nibble =
            parse_nibble(first).ok_or_else(|| format!("invalid hex byte token `{tok}`"))?;
        return Ok(BytePatternAtom::exact(nibble));
    };
    if chars.next().is_some() {
        return Err(format!(
            "invalid byte token `{tok}`: expected one or two hex digits or wildcards"
        ));
    }
    parse_byte_pair(first, second, tok)
}

/// Parses a 1-2 character mask token into a bitmask byte (`?`/`*` yield `0` bits).
fn parse_mask_token(token: &str) -> Result<u8, String> {
    let tok = token.trim();
    if is_wildcard_token(tok) {
        return Ok(0);
    }
    let mut chars = tok.chars();
    let Some(first) = chars.next() else {
        return Err("empty mask token".to_string());
    };
    let Some(second) = chars.next() else {
        // A single mask digit masks the low nibble, e.g. `F` == `0F`.
        return parse_nibble(first).ok_or_else(|| format!("invalid mask token `{tok}`"));
    };
    if chars.next().is_some() {
        return Err(format!("invalid mask token `{tok}`"));
    }
    let hi = if is_wildcard_char(first) {
        0u8
    } else {
        parse_nibble(first).ok_or_else(|| format!("invalid hex nibble in mask `{tok}`"))?
    };
    let lo = if is_wildcard_char(second) {
        0u8
    } else {
        parse_nibble(second).ok_or_else(|| format!("invalid hex nibble in mask `{tok}`"))?
    };
    Ok((hi << 4) | lo)
}

/// Splits whitespace/comma-separated or packed hex tokens without allocating per token.
fn tokenize_hex_stream(trimmed: &str) -> Result<Vec<&str>, String> {
    if trimmed.contains(|c: char| c.is_whitespace() || c == ',') {
        return Ok(trimmed
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|token| !token.is_empty())
            .map(strip_hex_prefix)
            .collect());
    }
    let stripped = strip_hex_prefix(trimmed);
    if !stripped.is_ascii() {
        return Err(format!(
            "invalid non-ASCII character in packed hex pattern `{trimmed}`"
        ));
    }
    if !stripped.len().is_multiple_of(2) {
        return Err("packed hex pattern must have an even number of characters".to_string());
    }
    let mut tokens = Vec::with_capacity(stripped.len() / 2);
    for idx in (0..stripped.len()).step_by(2) {
        tokens.push(&stripped[idx..idx + 2]);
    }
    Ok(tokens)
}

fn parse_ida(input: &str) -> Result<Vec<BytePatternAtom>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("enter a byte pattern (e.g. 48 89 5C ?? ?0)".to_string());
    }
    let tokens = tokenize_hex_stream(trimmed)?;
    if tokens.is_empty() {
        return Err("byte pattern is empty".to_string());
    }
    tokens.into_iter().map(parse_byte_token).collect()
}

fn parse_mask(mask: &str) -> Result<Vec<u8>, String> {
    let trimmed = mask.trim();
    if trimmed.is_empty() {
        return Err("mask is empty".to_string());
    }
    let tokens = tokenize_hex_stream(trimmed)?;
    if tokens.is_empty() {
        return Err("mask is empty".to_string());
    }
    tokens.into_iter().map(parse_mask_token).collect()
}

fn looks_like_code(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.starts_with('"')
        || trimmed.starts_with("b\"")
        || trimmed.starts_with("B\"")
        || trimmed.contains("\\x")
        || trimmed.contains("\\X")
    {
        return true;
    }
    trimmed
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .any(|token| {
            token.starts_with("0x")
                || token.starts_with("0X")
                || token.ends_with("u8")
                || token.ends_with("i8")
        })
}

fn parse_code(input: &str) -> Result<Vec<BytePatternAtom>, String> {
    let mut trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("enter a byte pattern (e.g. { 0x48, 0x89, ?? })".to_string());
    }
    if let Some(rest) = trimmed
        .strip_prefix("b\"")
        .or_else(|| trimmed.strip_prefix("B\""))
        .or_else(|| trimmed.strip_prefix('"'))
    {
        let inner = rest
            .strip_suffix('"')
            .ok_or_else(|| "unterminated byte string literal".to_string())?;
        return parse_escaped_byte_string(inner);
    }
    if let Some(rest) = trimmed.strip_prefix('{') {
        trimmed = rest
            .strip_suffix('}')
            .ok_or_else(|| "unbalanced `{` in byte array".to_string())?;
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        trimmed = rest
            .strip_suffix(']')
            .ok_or_else(|| "unbalanced `[` in byte array".to_string())?;
    } else if trimmed.ends_with('}') || trimmed.ends_with(']') {
        return Err("unbalanced bracket in byte array".to_string());
    }
    let mut out = Vec::new();
    for token in trimmed.split(|c: char| c == ',' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        out.push(parse_code_element(token)?);
    }
    if out.is_empty() {
        return Err("byte array is empty".to_string());
    }
    Ok(out)
}

fn parse_code_element(token: &str) -> Result<BytePatternAtom, String> {
    let mut tok = token.trim();
    for suffix in [
        "usize", "isize", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        if let Some(rest) = tok.strip_suffix(suffix) {
            tok = rest.trim_end_matches('_');
            break;
        }
    }
    if is_wildcard_token(tok) {
        return Ok(BytePatternAtom::wildcard());
    }
    let body = strip_hex_prefix(tok);
    let body: String = body.chars().filter(|&c| c != '_').collect();
    if body.is_empty() {
        return Err(format!("invalid byte literal `{token}`"));
    }
    parse_byte_token(&body).map_err(|_| {
        format!(
            "invalid byte literal `{token}`: expected 0x00-0xFF, a ?? wildcard, or a nibble mask like 0x4?"
        )
    })
}

fn parse_escaped_byte_string(inner: &str) -> Result<Vec<BytePatternAtom>, String> {
    let mut out = Vec::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            if !c.is_ascii() {
                return Err(format!(
                    "non-ASCII character `{c}` in byte string; use \\xNN escapes"
                ));
            }
            out.push(BytePatternAtom::exact(c as u8));
            continue;
        }
        let escape = chars
            .next()
            .ok_or_else(|| "trailing backslash in byte string".to_string())?;
        match escape {
            'x' | 'X' => {
                let hi = chars
                    .next()
                    .ok_or_else(|| "\\x escape needs two hex or wildcard digits".to_string())?;
                let lo = chars
                    .next()
                    .ok_or_else(|| "\\x escape needs two hex or wildcard digits".to_string())?;
                let atom = parse_byte_pair(hi, lo, "")
                    .map_err(|_| format!("invalid \\x escape `\\x{hi}{lo}`"))?;
                out.push(atom);
            }
            'n' => out.push(BytePatternAtom::exact(b'\n')),
            'r' => out.push(BytePatternAtom::exact(b'\r')),
            't' => out.push(BytePatternAtom::exact(b'\t')),
            '0' => out.push(BytePatternAtom::exact(0)),
            '\\' => out.push(BytePatternAtom::exact(b'\\')),
            '"' => out.push(BytePatternAtom::exact(b'"')),
            '\'' => out.push(BytePatternAtom::exact(b'\'')),
            '?' => out.push(BytePatternAtom::exact(b'?')),
            other => return Err(format!("unsupported escape `\\{other}` in byte string")),
        }
    }
    if out.is_empty() {
        return Err("byte string is empty".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ida_style_patterns_with_wildcards_and_nibbles() {
        let pat = BytePattern::parse("48 89 5C ?? ?0 4? * **").unwrap();
        assert_eq!(pat.len(), 8);
        assert!(pat.atoms()[0].matches(0x48));
        assert!(!pat.atoms()[0].matches(0x49));
        assert!(pat.atoms()[3].matches(0x00));
        assert!(pat.atoms()[3].matches(0xFF));
        assert!(pat.atoms()[4].matches(0x50));
        assert!(!pat.atoms()[4].matches(0x51));
        assert!(pat.atoms()[5].matches(0x40));
        assert!(!pat.atoms()[5].matches(0x50));
        assert_eq!(pat.atoms()[6], BytePatternAtom::wildcard());
        assert_eq!(pat.atoms()[7], BytePatternAtom::wildcard());
    }

    #[test]
    fn parses_packed_hex_and_prefixed_tokens() {
        let packed = BytePattern::parse("488B05????4885C0").unwrap();
        let spaced = BytePattern::parse("0x48 0x8B 0x05 ?? ?? 0x48 0x85 0xC0").unwrap();
        assert_eq!(packed, spaced);
        assert_eq!(packed.len(), 8);
    }

    #[test]
    fn parses_code_style_byte_arrays() {
        let braces = BytePattern::parse("{ 0x48, 0x8B, 0x05, ??, 0x?0, 0x4? }").unwrap();
        let brackets = BytePattern::parse("[0x48u8, 0x8Bu8, 0x05, 0x??, 0x?0, 0x4?]").unwrap();
        assert_eq!(braces, brackets);
        assert_eq!(braces.len(), 6);
        assert!(braces.atoms()[1].matches(0x8B));
        assert!(braces.atoms()[3].matches(0xAB));
        assert!(braces.atoms()[4].matches(0x70));
        assert!(!braces.atoms()[4].matches(0x71));
        assert!(braces.atoms()[5].matches(0x4F));
        assert!(!braces.atoms()[5].matches(0x5F));
    }

    #[test]
    fn parses_escaped_byte_strings() {
        let pat = BytePattern::parse("\"\\x48\\x8B\\x05\\x??\\x?0\\x4?\\n\"").unwrap();
        assert_eq!(pat.len(), 7);
        assert!(pat.atoms()[0].matches(0x48));
        assert!(pat.atoms()[3].matches(0x00));
        assert!(pat.atoms()[4].matches(0xA0));
        assert!(pat.atoms()[5].matches(0x4C));
        assert!(pat.atoms()[6].matches(b'\n'));
        let rust = BytePattern::parse("b\"\\x48\\x89\\x5chello\"").unwrap();
        assert_eq!(rust.len(), 8);
        assert!(rust.atoms()[3].matches(b'h'));
    }

    #[test]
    fn applies_explicit_masks_to_patterns() {
        let pat = BytePattern::parse_with_mask("48 8B ?? 05", "FF 0F ?? F?").unwrap();
        assert!(pat.atoms()[0].matches(0x48));
        assert!(!pat.atoms()[0].matches(0x49));
        assert!(pat.atoms()[1].matches(0xBB));
        assert!(!pat.atoms()[1].matches(0x8C));
        assert!(pat.atoms()[2].matches(0x12));
        assert!(pat.atoms()[3].matches(0x05));
        assert!(!pat.atoms()[3].matches(0x15));
        assert!(BytePattern::parse_with_mask("48", "FF 0F").is_err());
        assert!(BytePattern::parse_with_mask("48", "ZZ").is_err());
    }

    #[test]
    fn builds_patterns_from_bytes_and_mask() {
        let pat =
            BytePattern::from_bytes_and_mask(&[0x48, 0x8B, 0xAB], &[0xFF, 0xFF, 0x0F]).unwrap();
        assert!(pat.matches_at(&[0x48, 0x8B, 0xAB], 0));
        assert!(pat.matches_at(&[0x00, 0x48, 0x8B, 0xAB], 1));
        assert!(!pat.matches_at(&[0x48, 0x8B, 0xAC], 0));
        assert!(BytePattern::from_bytes_and_mask(&[0x48], &[0xFF, 0x00]).is_err());
        assert!(BytePattern::from_bytes_and_mask(&[], &[]).is_err());
        let oversized = vec![0x90; MAX_PATTERN_BYTES + 1];
        assert!(BytePattern::from_bytes_and_mask(&oversized, &oversized).is_err());
    }

    #[test]
    fn find_all_reports_offsets_and_respects_limit() {
        let bytes = [0x11, 0x48, 0x8B, 0x05, 0x22, 0x48, 0x8B, 0x05];
        let pat = BytePattern::parse("48 8B ??").unwrap();
        assert_eq!(pat.find_all(&bytes, 0), vec![1, 5]);
        assert_eq!(pat.find_all(&bytes, 1), vec![1]);
        assert!(pat.matches_at(&bytes, 1));
        assert!(!pat.matches_at(&bytes, 7));
        assert!(pat.find_all(&[0x48], 0).is_empty());
    }

    #[test]
    fn rejects_invalid_patterns() {
        assert!(BytePattern::parse("").is_err());
        assert!(BytePattern::parse("   ").is_err());
        assert!(BytePattern::parse("48 8G").is_err());
        assert!(BytePattern::parse("488B0").is_err());
        assert!(BytePattern::parse("éé").is_err());
        assert!(BytePattern::parse("{ 0x48, 0x8B").is_err());
        assert!(BytePattern::parse("{ 0x1234 }").is_err());
        assert!(BytePattern::parse("{ }").is_err());
        assert!(BytePattern::parse("\"\\x4\"").is_err());
        assert!(BytePattern::parse("\"\\q\"").is_err());
        assert!(BytePattern::parse_with_format("{ 0x48 }", BytePatternFormat::Ida).is_err());
    }

    #[test]
    fn auto_detects_both_styles() {
        assert_eq!(
            BytePattern::parse("48 8B ?? 05").unwrap(),
            BytePattern::parse_with_format("48 8B ?? 05", BytePatternFormat::Ida).unwrap()
        );
        assert_eq!(
            BytePattern::parse("{ 0x48, 0x8B, ??, 0x05 }").unwrap(),
            BytePattern::parse_with_format("{ 0x48, 0x8B, ??, 0x05 }", BytePatternFormat::Code)
                .unwrap()
        );
    }

    #[test]
    fn search_options_resolve_limits_and_scope_builders() {
        let opts = ByteSearchOptions::default();
        assert_eq!(opts.resolved_max_hits(), DEFAULT_MAX_HITS);
        assert!(!opts.whole_binary);
        let opts = ByteSearchOptions::whole_binary().with_max_hits(MAX_MAX_HITS + 5);
        assert!(opts.whole_binary);
        assert_eq!(opts.resolved_max_hits(), MAX_MAX_HITS);
        let opts = ByteSearchOptions::default()
            .with_range(0x401000, 0x402000)
            .with_mask("FF FF")
            .with_format(BytePatternFormat::Code);
        assert_eq!(opts.start, Some(0x401000));
        assert_eq!(opts.end, Some(0x402000));
        assert_eq!(opts.mask.as_deref(), Some("FF FF"));
        assert_eq!(opts.format, BytePatternFormat::Code);
        assert_eq!(
            ByteSearchOptions::default()
                .with_section(".text")
                .section
                .as_deref(),
            Some(".text")
        );
        assert_eq!(
            ByteSearchOptions::default()
                .with_module("example.exe")
                .module
                .as_deref(),
            Some("example.exe")
        );
    }
}
