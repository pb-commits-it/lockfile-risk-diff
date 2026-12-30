//! Linear RFC 8259 JSON pre-scanner enforcing nesting depth bounds, duplicate-key
//! rejection (after full `\uXXXX` escape decoding), and optional line-number capture
//! for top-level `"packages"` entries.

use std::collections::{HashMap, HashSet};

/// Maximum JSON container nesting depth accepted for lockfiles and policy files.
pub const MAX_JSON_DEPTH: usize = 64;

/// Validate that `content` is syntactically valid RFC 8259 JSON within `max_depth`
/// nesting levels and contains no duplicate object keys at any nesting level.
#[allow(dead_code)]
pub fn validate_no_duplicate_keys(content: &str, max_depth: usize) -> Result<(), String> {
    let mut scanner = JsonScanner::new(content, max_depth, false, None);
    scanner.scan()?;
    Ok(())
}

/// Validate `content` (depth <= `max_depth`, zero duplicate keys at any depth, and at
/// most `max_packages` entries in the top-level `"packages"` object when specified) and
/// return a map from decoded top-level `"packages"` key to its 1-based line number.
pub fn scan_and_collect_package_lines(
    content: &str,
    max_depth: usize,
    max_packages: Option<usize>,
) -> Result<HashMap<String, usize>, String> {
    let mut scanner = JsonScanner::new(content, max_depth, true, max_packages);
    scanner.scan()?;
    Ok(scanner.package_lines)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ObjExpect {
    KeyOrClose,
    KeyOnly,
    Colon,
    Value,
    CommaOrClose,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ArrExpect {
    ValueOrClose,
    ValueOnly,
    CommaOrClose,
}

enum Frame {
    Object {
        /// Keys seen in this object (empty when `collect_lines` is true, because
        /// `package_lines` itself serves as the duplicate-key set).
        keys: HashSet<String>,
        expect: ObjExpect,
        collect_lines: bool,
        pending_packages: bool,
    },
    Array {
        expect: ArrExpect,
    },
}

struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    max_depth: usize,
    capture_packages: bool,
    max_packages: Option<usize>,
    package_lines: HashMap<String, usize>,
}

impl<'a> JsonScanner<'a> {
    fn new(
        content: &'a str,
        max_depth: usize,
        capture_packages: bool,
        max_packages: Option<usize>,
    ) -> Self {
        Self {
            bytes: content.as_bytes(),
            pos: 0,
            line: 1,
            max_depth,
            capture_packages,
            max_packages,
            package_lines: HashMap::new(),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\n' => {
                    self.pos += 1;
                    self.line += 1;
                }
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn scan(&mut self) -> Result<(), String> {
        let mut stack: Vec<Frame> = Vec::new();
        self.skip_ws();
        self.start_value(&mut stack, false)?;

        while !stack.is_empty() {
            let is_root_obj = stack.len() == 1;
            self.skip_ws();
            match stack.last_mut().expect("stack checked non-empty") {
                Frame::Object {
                    keys,
                    expect,
                    collect_lines,
                    pending_packages,
                } => match *expect {
                    ObjExpect::KeyOrClose => match self.peek() {
                        Some(b'}') => {
                            self.pos += 1;
                            stack.pop();
                        }
                        Some(b'"') => {
                            let collect = *collect_lines;
                            let key_line = self.line;
                            let key = self.scan_string(true)?;
                            if collect {
                                if let Some(cap) = self.max_packages {
                                    if self.package_lines.len() >= cap {
                                        return Err(format!(
                                            "JSON 'packages' map exceeds maximum of {cap} entries"
                                        ));
                                    }
                                }
                                if self.package_lines.insert(key.clone(), key_line).is_some() {
                                    return Err(format!(
                                        "duplicate JSON object key '{key}' at line {key_line}"
                                    ));
                                }
                            } else if !keys.insert(key.clone()) {
                                return Err(format!(
                                    "duplicate JSON object key '{key}' at line {key_line}"
                                ));
                            }
                            *pending_packages =
                                self.capture_packages && is_root_obj && key == "packages";
                            *expect = ObjExpect::Colon;
                        }
                        _ => {
                            return Err(format!(
                                "expected object key or '}}' at line {}",
                                self.line
                            ));
                        }
                    },
                    ObjExpect::KeyOnly => match self.peek() {
                        Some(b'"') => {
                            let collect = *collect_lines;
                            let key_line = self.line;
                            let key = self.scan_string(true)?;
                            if collect {
                                if let Some(cap) = self.max_packages {
                                    if self.package_lines.len() >= cap {
                                        return Err(format!(
                                            "JSON 'packages' map exceeds maximum of {cap} entries"
                                        ));
                                    }
                                }
                                if self.package_lines.insert(key.clone(), key_line).is_some() {
                                    return Err(format!(
                                        "duplicate JSON object key '{key}' at line {key_line}"
                                    ));
                                }
                            } else if !keys.insert(key.clone()) {
                                return Err(format!(
                                    "duplicate JSON object key '{key}' at line {key_line}"
                                ));
                            }
                            *pending_packages =
                                self.capture_packages && is_root_obj && key == "packages";
                            *expect = ObjExpect::Colon;
                        }
                        _ => {
                            return Err(format!(
                                "expected object key after ',' at line {}",
                                self.line
                            ));
                        }
                    },
                    ObjExpect::Colon => match self.peek() {
                        Some(b':') => {
                            self.pos += 1;
                            *expect = ObjExpect::Value;
                        }
                        _ => {
                            return Err(format!("expected ':' at line {}", self.line));
                        }
                    },
                    ObjExpect::Value => {
                        let collect_next = *pending_packages;
                        *pending_packages = false;
                        *expect = ObjExpect::CommaOrClose;
                        self.start_value(&mut stack, collect_next)?;
                    }
                    ObjExpect::CommaOrClose => match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                            *expect = ObjExpect::KeyOnly;
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            stack.pop();
                        }
                        _ => {
                            return Err(format!("expected ',' or '}}' at line {}", self.line));
                        }
                    },
                },
                Frame::Array { expect } => match *expect {
                    ArrExpect::ValueOrClose => match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            stack.pop();
                        }
                        Some(_) => {
                            *expect = ArrExpect::CommaOrClose;
                            self.start_value(&mut stack, false)?;
                        }
                        None => {
                            return Err(format!("unterminated JSON array at line {}", self.line));
                        }
                    },
                    ArrExpect::ValueOnly => match self.peek() {
                        Some(b']') | None => {
                            return Err(format!(
                                "expected array value after ',' at line {}",
                                self.line
                            ));
                        }
                        Some(_) => {
                            *expect = ArrExpect::CommaOrClose;
                            self.start_value(&mut stack, false)?;
                        }
                    },
                    ArrExpect::CommaOrClose => match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                            *expect = ArrExpect::ValueOnly;
                        }
                        Some(b']') => {
                            self.pos += 1;
                            stack.pop();
                        }
                        _ => {
                            return Err(format!("expected ',' or ']' at line {}", self.line));
                        }
                    },
                },
            }
        }

        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing JSON content at line {}", self.line));
        }
        Ok(())
    }

    fn start_value(
        &mut self,
        stack: &mut Vec<Frame>,
        collect_packages: bool,
    ) -> Result<(), String> {
        let Some(b) = self.peek() else {
            return Err(format!(
                "unexpected end of JSON input at line {}",
                self.line
            ));
        };
        match b {
            b'{' => {
                if stack.len() + 1 > self.max_depth {
                    return Err(format!(
                        "JSON nesting depth exceeds maximum of {} at line {}",
                        self.max_depth, self.line
                    ));
                }
                self.pos += 1;
                stack.push(Frame::Object {
                    keys: HashSet::new(),
                    expect: ObjExpect::KeyOrClose,
                    collect_lines: collect_packages,
                    pending_packages: false,
                });
                Ok(())
            }
            b'[' => {
                if stack.len() + 1 > self.max_depth {
                    return Err(format!(
                        "JSON nesting depth exceeds maximum of {} at line {}",
                        self.max_depth, self.line
                    ));
                }
                self.pos += 1;
                stack.push(Frame::Array {
                    expect: ArrExpect::ValueOrClose,
                });
                Ok(())
            }
            b'"' => {
                let _ = self.scan_string(false)?;
                Ok(())
            }
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.scan_number(),
            _ => Err(format!(
                "unexpected JSON token '{}' at line {}",
                b as char, self.line
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at line {}", self.line))
        }
    }

    fn scan_number(&mut self) -> Result<(), String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero in JSON number at line {}", self.line));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at line {}", self.line)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "invalid fractional JSON number at line {}",
                    self.line
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "invalid exponent in JSON number at line {}",
                    self.line
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if self.pos == start {
            return Err(format!("invalid JSON number at line {}", self.line));
        }
        Ok(())
    }

    fn scan_string(&mut self, decode: bool) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at line {}", self.line));
        }
        self.pos += 1;
        let mut out = String::new();
        let mut seg_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                if decode && seg_start < self.pos {
                    let seg =
                        std::str::from_utf8(&self.bytes[seg_start..self.pos]).map_err(|_| {
                            format!("invalid UTF-8 in JSON string at line {}", self.line)
                        })?;
                    out.push_str(seg);
                }
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!(
                    "unescaped control character in JSON string at line {}",
                    self.line
                ));
            }
            if b == b'\\' {
                if decode && seg_start < self.pos {
                    let seg =
                        std::str::from_utf8(&self.bytes[seg_start..self.pos]).map_err(|_| {
                            format!("invalid UTF-8 in JSON string at line {}", self.line)
                        })?;
                    out.push_str(seg);
                }
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(format!("unterminated JSON escape at line {}", self.line));
                };
                self.pos += 1;
                match esc {
                    b'"' => {
                        if decode {
                            out.push('"');
                        }
                    }
                    b'\\' => {
                        if decode {
                            out.push('\\');
                        }
                    }
                    b'/' => {
                        if decode {
                            out.push('/');
                        }
                    }
                    b'b' => {
                        if decode {
                            out.push('\x08');
                        }
                    }
                    b'f' => {
                        if decode {
                            out.push('\x0c');
                        }
                    }
                    b'n' => {
                        if decode {
                            out.push('\n');
                        }
                    }
                    b'r' => {
                        if decode {
                            out.push('\r');
                        }
                    }
                    b't' => {
                        if decode {
                            out.push('\t');
                        }
                    }
                    b'u' => {
                        let code = self.read_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(format!(
                                    "unpaired UTF-16 high surrogate in JSON string at line {}",
                                    self.line
                                ));
                            }
                            self.pos += 2;
                            let low = self.read_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!(
                                    "invalid UTF-16 low surrogate in JSON string at line {}",
                                    self.line
                                ));
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp).ok_or_else(|| {
                                format!("invalid Unicode scalar value at line {}", self.line)
                            })?;
                            if decode {
                                out.push(ch);
                            }
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(format!(
                                "unpaired UTF-16 low surrogate in JSON string at line {}",
                                self.line
                            ));
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                format!("invalid Unicode escape at line {}", self.line)
                            })?;
                            if decode {
                                out.push(ch);
                            }
                        }
                    }
                    _ => {
                        return Err(format!(
                            "invalid JSON escape '\\{}' at line {}",
                            esc as char, self.line
                        ));
                    }
                }
                seg_start = self.pos;
                continue;
            }
            self.pos += 1;
        }
        Err(format!("unterminated JSON string at line {}", self.line))
    }

    fn read_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(format!(
                "truncated \\uXXXX escape in JSON string at line {}",
                self.line
            ));
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(format!(
                        "invalid hex digit in \\uXXXX escape at line {}",
                        self.line
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_nesting_beyond_max_depth() {
        let ok = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(validate_no_duplicate_keys(&ok, MAX_JSON_DEPTH).is_ok());

        let too_deep = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let err = validate_no_duplicate_keys(&too_deep, MAX_JSON_DEPTH).unwrap_err();
        assert!(err.contains("nesting depth"), "{err}");
    }

    #[test]
    fn rejects_plain_and_unicode_escaped_duplicate_keys() {
        let plain = r#"{"a": 1, "a": 2}"#;
        let err = validate_no_duplicate_keys(plain, MAX_JSON_DEPTH).unwrap_err();
        assert!(err.contains("duplicate JSON object key 'a'"), "{err}");

        let escaped = r#"{"foo": 1, "\u0066oo": 2}"#;
        let err = validate_no_duplicate_keys(escaped, MAX_JSON_DEPTH).unwrap_err();
        assert!(err.contains("duplicate JSON object key 'foo'"), "{err}");

        let nested = r#"{"outer": {"k": 1, "k": 2}}"#;
        let err = validate_no_duplicate_keys(nested, MAX_JSON_DEPTH).unwrap_err();
        assert!(err.contains("duplicate JSON object key 'k'"), "{err}");

        // Surrogate pair decoding for duplicate key detection.
        let surrogate_dup = "{\"\\uD83D\\uDE00\": 1, \"\u{1F600}\": 2}";
        assert!(validate_no_duplicate_keys(surrogate_dup, MAX_JSON_DEPTH).is_err());
    }

    #[test]
    fn captures_exact_one_based_package_lines() {
        let doc = "{\n  \"name\": \"demo\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\n      \"name\": \"demo\"\n    },\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.21\"\n    },\n    \"node_modules/@scope/pkg\": {\n      \"version\": \"1.0.0\"\n    }\n  }\n}\n";
        let lines = scan_and_collect_package_lines(doc, MAX_JSON_DEPTH, Some(100)).unwrap();
        assert_eq!(lines.get("").copied(), Some(5));
        assert_eq!(lines.get("node_modules/lodash").copied(), Some(8));
        assert_eq!(lines.get("node_modules/@scope/pkg").copied(), Some(11));
    }

    #[test]
    fn enforces_max_packages_cap() {
        let doc = r#"{"packages": {"": {}, "node_modules/a": {}, "node_modules/b": {}}}"#;
        assert!(scan_and_collect_package_lines(doc, MAX_JSON_DEPTH, Some(2)).is_err());
        assert!(scan_and_collect_package_lines(doc, MAX_JSON_DEPTH, Some(3)).is_ok());
    }
}
