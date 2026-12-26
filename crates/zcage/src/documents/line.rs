//! The writer of one line of JSON: printable ASCII only, so that nothing in it acts
//! on a terminal. The same value gives the same bytes.

use std::fmt::Write;

/// The values that a document can hold. There is no number with a fraction and no
/// negative one.
pub(super) enum Json<'a> {
    Null,
    Bool(bool),
    Number(u64),
    Text(String),
    Borrowed(&'a str),
    List(Vec<Json<'a>>),
    Object(Vec<(&'static str, Json<'a>)>),
}

impl<'a> Json<'a> {
    pub(super) fn from(text: &'a str) -> Json<'a> {
        Json::Borrowed(text)
    }

    pub(super) fn names(names: &[&'a str]) -> Json<'a> {
        Json::List(names.iter().map(|&name| Json::Borrowed(name)).collect())
    }

    /// A request or correlation ID, as a UUID in small letters with hyphens.
    pub(super) fn id(id: Option<u128>) -> Json<'a> {
        let Some(id) = id else { return Json::Null };
        let hex = format!("{id:032x}");
        let part = |from, to| &hex[from..to];
        let parts = [
            part(0, 8),
            part(8, 12),
            part(12, 16),
            part(16, 20),
            part(20, 32),
        ];
        Json::Text(parts.join("-"))
    }

    /// A time, in milliseconds since 1970, as a decimal string.
    pub(super) fn time(unix_ms: Option<u64>) -> Json<'a> {
        unix_ms.map_or(Json::Null, |ms| Json::Text(ms.to_string()))
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(yes) => out.push_str(if *yes { "true" } else { "false" }),
            Json::Number(n) => out.push_str(&n.to_string()),
            Json::Text(text) => quoted(out, text),
            Json::Borrowed(text) => quoted(out, text),
            Json::List(items) => {
                out.push('[');
                for (n, item) in items.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Object(members) => {
                out.push('{');
                for (n, (name, value)) in members.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    quoted(out, name);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// A JSON string. What is not printable ASCII is written as `\uXXXX`.
pub(super) fn quoted(out: &mut String, text: &str) {
    out.push('"');
    for unit in text.encode_utf16() {
        match u8::try_from(unit) {
            Ok(b'"') => out.push_str("\\\""),
            Ok(b'\\') => out.push_str("\\\\"),
            Ok(byte @ b' '..=b'~') => out.push(char::from(byte)),
            // Writing to a String never fails.
            _ => _ = write!(out, "\\u{unit:04x}"),
        }
    }
    out.push('"');
}

/// The object as one line, with the end of the line.
pub(super) fn of(members: Vec<(&'static str, Json)>) -> String {
    let mut out = String::new();
    Json::Object(members).write(&mut out);
    out.push('\n');
    out
}
