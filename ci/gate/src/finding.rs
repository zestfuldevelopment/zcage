//! One reason for a red gate. The code is stable so self-tests can assert it.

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
}
