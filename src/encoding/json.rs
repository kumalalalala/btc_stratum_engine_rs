use std::collections::BTreeMap;
use std::fmt::{self, Write};

const MAX_JSON_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonNumber {
    PosInt(u64),
    NegInt(i64),
    Float(f64),
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    #[inline]
    pub fn from_u64(v: u64) -> Self {
        JsonValue::Number(JsonNumber::PosInt(v))
    }

    #[inline]
    pub fn from_i64(v: i64) -> Self {
        if v >= 0 {
            JsonValue::Number(JsonNumber::PosInt(v as u64))
        } else {
            JsonValue::Number(JsonNumber::NegInt(v))
        }
    }

    #[inline]
    pub fn from_f64_checked(v: f64) -> Result<Self, String> {
        if !v.is_finite() {
            return Err("non-finite float cannot be represented in JSON".to_string());
        }
        Ok(JsonValue::Number(JsonNumber::Float(if v == 0.0 {
            0.0
        } else {
            v
        })))
    }

    #[inline]
    pub fn from_f64_or_null(v: f64) -> Self {
        if !v.is_finite() {
            JsonValue::Null
        } else {
            JsonValue::Number(JsonNumber::Float(if v == 0.0 { 0.0 } else { v }))
        }
    }

    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    #[inline]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(JsonNumber::PosInt(u)) => Some(*u),
            _ => None,
        }
    }

    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(JsonNumber::PosInt(u)) => i64::try_from(*u).ok(),
            JsonValue::Number(JsonNumber::NegInt(i)) => Some(*i),
            _ => None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(JsonNumber::PosInt(u)) => Some(*u as f64),
            JsonValue::Number(JsonNumber::NegInt(i)) => Some(*i as f64),
            JsonValue::Number(JsonNumber::Float(f)) => Some(*f),
            _ => None,
        }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(obj) => Some(obj),
            _ => None,
        }
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(obj) => obj.get(key),
            _ => None,
        }
    }
}

impl From<bool> for JsonValue {
    fn from(v: bool) -> Self {
        JsonValue::Bool(v)
    }
}

impl From<u64> for JsonValue {
    fn from(v: u64) -> Self {
        JsonValue::from_u64(v)
    }
}

impl From<i64> for JsonValue {
    fn from(v: i64) -> Self {
        JsonValue::from_i64(v)
    }
}

impl From<&str> for JsonValue {
    fn from(v: &str) -> Self {
        JsonValue::String(v.to_string())
    }
}

impl From<String> for JsonValue {
    fn from(v: String) -> Self {
        JsonValue::String(v)
    }
}

impl From<Vec<JsonValue>> for JsonValue {
    fn from(v: Vec<JsonValue>) -> Self {
        JsonValue::Array(v)
    }
}

impl From<BTreeMap<String, JsonValue>> for JsonValue {
    fn from(v: BTreeMap<String, JsonValue>) -> Self {
        JsonValue::Object(v)
    }
}

impl fmt::Display for JsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_compact(self, f)
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!(
                "expected '{}' at byte {}",
                String::from_utf8_lossy(lit),
                self.pos
            ))
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing data at byte {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        match self.peek() {
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!("unexpected byte 0x{b:02x} at byte {}", self.pos)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("incomplete \\uXXXX escape".to_string());
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let b = self.bytes[self.pos + i];
            let nib = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(format!(
                        "invalid hex digit in \\uXXXX escape at byte {}",
                        self.pos + i
                    ))
                }
            };
            val = (val << 4) | nib;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return String::from_utf8(out).map_err(|e| format!("utf8 error: {e}"));
            }
            if b < 0x20 {
                return Err(format!(
                    "unescaped control byte 0x{b:02x} at byte {}",
                    self.pos
                ));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated JSON string escape".to_string())?;
                match esc {
                    b'"' | b'\\' | b'/' => {
                        out.push(esc);
                        self.pos += 1;
                    }
                    b'b' => {
                        out.push(0x08);
                        self.pos += 1;
                    }
                    b'f' => {
                        out.push(0x0c);
                        self.pos += 1;
                    }
                    b'n' => {
                        out.push(b'\n');
                        self.pos += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        self.pos += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        let u1 = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&u1) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired high UTF-16 surrogate".to_string());
                            }
                            self.pos += 2;
                            let u2 = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&u2) {
                                return Err("invalid low UTF-16 surrogate".to_string());
                            }
                            let cp =
                                0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                            char::from_u32(cp)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return Err("unpaired low UTF-16 surrogate".to_string());
                        } else {
                            char::from_u32(u1 as u32)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?
                        };
                        let mut utf8_buf = [0u8; 4];
                        let encoded = ch.encode_utf8(&mut utf8_buf);
                        out.extend_from_slice(encoded.as_bytes());
                    }
                    _ => {
                        return Err(format!(
                            "invalid escape '\\{}' at byte {}",
                            esc as char, self.pos
                        ));
                    }
                }
            } else {
                out.push(b);
                self.pos += 1;
            }
        }

        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let is_neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zero in JSON number".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("expected digit in JSON number at byte {}", self.pos)),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected digit after '.' at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("expected digit in exponent at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let s = &self.src[start..self.pos];
        if !is_float {
            if is_neg {
                if s == "-0" {
                    return Ok(JsonValue::Number(JsonNumber::PosInt(0)));
                }
                match s.parse::<i64>() {
                    Ok(v) => Ok(JsonValue::Number(JsonNumber::NegInt(v))),
                    Err(_) => parse_finite_f64(s),
                }
            } else {
                match s.parse::<u64>() {
                    Ok(v) => Ok(JsonValue::Number(JsonNumber::PosInt(v))),
                    Err(_) => parse_finite_f64(s),
                }
            }
        } else {
            parse_finite_f64(s)
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeded {MAX_JSON_DEPTH}"));
        }
        self.depth += 1;
        self.pos += 1; // skip '['
        self.skip_ws();

        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }

        loop {
            self.skip_ws();
            let item = self.parse_value()?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(b) => {
                    return Err(format!(
                        "expected ',' or ']' in array at byte {}, found 0x{b:02x}",
                        self.pos
                    ))
                }
                None => return Err("unterminated JSON array".to_string()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeded {MAX_JSON_DEPTH}"));
        }
        self.depth += 1;
        self.pos += 1; // skip '{'
        self.skip_ws();

        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }

        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after object key at byte {}", self.pos));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(b) => {
                    return Err(format!(
                        "expected ',' or '}}' in object at byte {}, found 0x{b:02x}",
                        self.pos
                    ))
                }
                None => return Err("unterminated JSON object".to_string()),
            }
        }
    }
}

fn parse_finite_f64(s: &str) -> Result<JsonValue, String> {
    let f = s
        .parse::<f64>()
        .map_err(|e| format!("invalid JSON float '{s}': {e}"))?;
    if !f.is_finite() {
        return Err(format!("non-finite JSON float '{s}'"));
    }
    Ok(JsonValue::Number(JsonNumber::Float(if f == 0.0 {
        0.0
    } else {
        f
    })))
}

/// Strictly parses an RFC 8259 JSON string.
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    Parser::new(input).parse_root()
}

fn write_escaped_str<W: Write>(s: &str, out: &mut W) -> fmt::Result {
    out.write_char('"')?;
    for ch in s.chars() {
        match ch {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            '\u{0008}' => out.write_str("\\b")?,
            '\u{000C}' => out.write_str("\\f")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
            c => out.write_char(c)?,
        }
    }
    out.write_char('"')
}

fn write_number<W: Write>(n: &JsonNumber, out: &mut W) -> fmt::Result {
    match n {
        JsonNumber::PosInt(u) => write!(out, "{u}"),
        JsonNumber::NegInt(i) => write!(out, "{i}"),
        JsonNumber::Float(f) => {
            if !f.is_finite() {
                out.write_str("null")
            } else if *f == 0.0 {
                out.write_char('0')
            } else {
                write!(out, "{f}")
            }
        }
    }
}

fn write_compact<W: Write>(val: &JsonValue, out: &mut W) -> fmt::Result {
    match val {
        JsonValue::Null => out.write_str("null"),
        JsonValue::Bool(b) => out.write_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => write_number(n, out),
        JsonValue::String(s) => write_escaped_str(s, out),
        JsonValue::Array(arr) => {
            out.write_char('[')?;
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.write_char(',')?;
                }
                write_compact(item, out)?;
            }
            out.write_char(']')
        }
        JsonValue::Object(obj) => {
            out.write_char('{')?;
            for (i, (k, v)) in obj.iter().enumerate() {
                if i > 0 {
                    out.write_char(',')?;
                }
                write_escaped_str(k, out)?;
                out.write_char(':')?;
                write_compact(v, out)?;
            }
            out.write_char('}')
        }
    }
}

fn write_pretty<W: Write>(val: &JsonValue, out: &mut W, indent: usize) -> fmt::Result {
    match val {
        JsonValue::Array(arr) => {
            if arr.is_empty() {
                return out.write_str("[]");
            }
            out.write_str("[\n")?;
            for (i, item) in arr.iter().enumerate() {
                for _ in 0..(indent + 2) {
                    out.write_char(' ')?;
                }
                write_pretty(item, out, indent + 2)?;
                if i + 1 < arr.len() {
                    out.write_char(',')?;
                }
                out.write_char('\n')?;
            }
            for _ in 0..indent {
                out.write_char(' ')?;
            }
            out.write_char(']')
        }
        JsonValue::Object(obj) => {
            if obj.is_empty() {
                return out.write_str("{}");
            }
            out.write_str("{\n")?;
            let len = obj.len();
            for (i, (k, v)) in obj.iter().enumerate() {
                for _ in 0..(indent + 2) {
                    out.write_char(' ')?;
                }
                write_escaped_str(k, out)?;
                out.write_str(": ")?;
                write_pretty(v, out, indent + 2)?;
                if i + 1 < len {
                    out.write_char(',')?;
                }
                out.write_char('\n')?;
            }
            for _ in 0..indent {
                out.write_char(' ')?;
            }
            out.write_char('}')
        }
        _ => write_compact(val, out),
    }
}

/// Serializes a `JsonValue` as compact single-line RFC 8259 JSON.
pub fn to_json_string(value: &JsonValue) -> String {
    let mut s = String::new();
    let _ = write_compact(value, &mut s);
    s
}

/// Serializes a `JsonValue` with 2-space indentation.
pub fn to_json_pretty(value: &JsonValue) -> String {
    let mut s = String::new();
    let _ = write_pretty(value, &mut s, 0);
    s
}
