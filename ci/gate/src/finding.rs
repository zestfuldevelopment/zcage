//! One reason for a red gate. The code is stable so self-tests can assert it.

use serde_json::{json, Value};

#[derive(Debug)]
pub struct Finding {
    pub code: &'static str,
    pub detail: String,
}

impl Finding {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Finding {
            code,
            detail: detail.into(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({ "code": self.code, "detail": self.detail.trim_end() })
    }
}
