//! Source rules for a proved crate. Verus reports success for code it never
//! checked, so anything that can hide code from it is rejected here. These are
//! allowlists where possible. Extending one is a reviewed change to this file.

use crate::finding::Finding;
use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

const BANNED: &[&str] = &[
    "admit",
    "assume",
    "assume_new",
    "assume_specification",
    "axiom",
    "cfg",
    "cfg_attr",
    "exec_allows_no_decreases_clause",
    "extern",
    "external",
    "external_body",
    "external_fn_specification",
    "external_trait_impl",
    "external_trait_specification",
    "external_type_specification",
    "include",
    "include_bytes",
    "include_str",
    "isize",
    "trait",
    "uninterp",
    "unsafe",
    "usize",
    "verifier",
    "verus_keep_ghost",
];

const ATTRIBUTES: &[&str] = &[
    "allow", "auto", "derive", "doc", "forbid", "inline", "must_use", "no_std", "trigger",
];

const DERIVES: &[&str] = &[
    "Clone",
    "Copy",
    "Debug",
    "Eq",
    "Hash",
    "Ord",
    "PartialEq",
    "PartialOrd",
    "Structural",
];

/// Words that may precede a unary `!`, so `return !(x)` is not read as a macro.
const BEFORE_NOT: &[&str] = &[
    "break",
    "by",
    "decreases",
    "else",
    "ensures",
    "if",
    "in",
    "invariant",
    "invariant_ensures",
    "invariant_except_break",
    "let",
    "match",
    "move",
    "mut",
    "recommends",
    "requires",
    "return",
    "returns",
    "while",
    "yield",
];

pub fn lint(file: &str, source: &str) -> Vec<Finding> {
    let tokens: TokenStream = match source.parse() {
        Ok(tokens) => tokens,
        Err(error) => return vec![Finding::new("lint.parse", format!("{file}: {error}"))],
    };
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    let mut lint = Lint {
        file,
        findings: Vec::new(),
    };
    lint.top_level(&tokens);
    lint.findings
}

struct Lint<'a> {
    file: &'a str,
    findings: Vec<Finding>,
}

fn ident(token: Option<&TokenTree>) -> Option<String> {
    match token {
        Some(TokenTree::Ident(name)) => Some(name.to_string()),
        _ => None,
    }
}

fn is_punct(token: Option<&TokenTree>, ch: char) -> bool {
    matches!(token, Some(TokenTree::Punct(p)) if p.as_char() == ch)
}

fn group(token: Option<&TokenTree>, delimiter: Delimiter) -> Option<Vec<TokenTree>> {
    match token {
        Some(TokenTree::Group(g)) if g.delimiter() == delimiter => {
            Some(g.stream().into_iter().collect())
        }
        _ => None,
    }
}

impl Lint<'_> {
    fn report(&mut self, code: &'static str, at: &TokenTree, message: String) {
        let line = at.span().start().line;
        self.findings.push(Finding::new(
            code,
            format!("{}:{line}: {message}", self.file),
        ));
    }

    /// Only attributes, `use`, out-of-line `mod` and `verus!` blocks may appear
    /// outside `verus!`.
    fn top_level(&mut self, tokens: &[TokenTree]) {
        let mut i = 0;
        while i < tokens.len() {
            if is_punct(tokens.get(i), '#') {
                let bracket = i + 1 + usize::from(is_punct(tokens.get(i + 1), '!'));
                if group(tokens.get(bracket), Delimiter::Bracket).is_some() {
                    self.walk(&tokens[i..=bracket]);
                    i = bracket + 1;
                    continue;
                }
            }
            if ident(tokens.get(i)).as_deref() == Some("verus") && is_punct(tokens.get(i + 1), '!')
            {
                if let Some(TokenTree::Group(body)) = tokens.get(i + 2) {
                    let body: Vec<TokenTree> = body.stream().into_iter().collect();
                    self.walk(&body);
                    i += 3;
                    continue;
                }
            }
            let mut j = i;
            if ident(tokens.get(j)).as_deref() == Some("pub") {
                j += 1;
                if group(tokens.get(j), Delimiter::Parenthesis).is_some() {
                    j += 1;
                }
            }
            match ident(tokens.get(j)).as_deref() {
                Some("use") => {
                    let end = (j..tokens.len())
                        .find(|&k| is_punct(tokens.get(k), ';'))
                        .unwrap_or(tokens.len() - 1);
                    self.walk(&tokens[i..=end]);
                    i = end + 1;
                }
                Some("mod") if is_punct(tokens.get(j + 2), ';') => {
                    self.walk(&tokens[i..=j + 2]);
                    i = j + 3;
                }
                _ => {
                    self.report(
                        "lint.outside-verus",
                        &tokens[i],
                        format!("`{}` is outside verus!", tokens[i]),
                    );
                    // Report each offending item once: skip past its end.
                    let end = (i..tokens.len())
                        .find(|&k| {
                            is_punct(tokens.get(k), ';')
                                || group(tokens.get(k), Delimiter::Brace).is_some()
                        })
                        .unwrap_or(tokens.len() - 1);
                    self.walk(&tokens[i..=end]);
                    i = end + 1;
                }
            }
        }
    }

    fn walk(&mut self, tokens: &[TokenTree]) {
        for (i, token) in tokens.iter().enumerate() {
            match token {
                TokenTree::Ident(name) => {
                    let name = name.to_string();
                    let plain = name.strip_prefix("r#").unwrap_or(&name);
                    if BANNED.contains(&plain) {
                        self.report("lint.identifier", token, format!("`{name}` is banned"));
                    }
                    let bang = matches!(tokens.get(i + 1), Some(TokenTree::Punct(p))
                        if p.as_char() == '!' && p.spacing() == Spacing::Alone);
                    if bang
                        && matches!(tokens.get(i + 2), Some(TokenTree::Group(_)))
                        && !BEFORE_NOT.contains(&plain)
                    {
                        self.report("lint.macro", token, format!("macro `{name}!` is banned"));
                    }
                    if plain == "pub" {
                        self.exported_fn(&tokens[i..]);
                    }
                }
                TokenTree::Punct(p) if p.as_char() == '#' => {
                    let bracket = i + 1 + usize::from(is_punct(tokens.get(i + 1), '!'));
                    if let Some(attribute) = group(tokens.get(bracket), Delimiter::Bracket) {
                        self.attribute(token, &attribute);
                    }
                }
                TokenTree::Group(g) => {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    self.walk(&inner);
                }
                _ => {}
            }
        }
    }

    fn attribute(&mut self, at: &TokenTree, attribute: &[TokenTree]) {
        let name = ident(attribute.first()).unwrap_or_default();
        if !ATTRIBUTES.contains(&name.as_str()) {
            self.report(
                "lint.attribute",
                at,
                format!("attribute `{name}` is not allowed"),
            );
            return;
        }
        if name == "derive" {
            for token in group(attribute.get(1), Delimiter::Parenthesis).unwrap_or_default() {
                if let Some(derive) = ident(Some(&token)) {
                    if !DERIVES.contains(&derive.as_str()) {
                        self.report(
                            "lint.attribute",
                            at,
                            format!("derive `{derive}` is not allowed"),
                        );
                    }
                }
            }
        }
    }

    /// Rust callers do not check `requires`, so an exported exec function must
    /// have none: it has to deny bad input itself.
    fn exported_fn(&mut self, tokens: &[TokenTree]) {
        let mut i = 1;
        if group(tokens.get(i), Delimiter::Parenthesis).is_some() {
            return; // pub(crate) and friends are not exported
        }
        let mut exec = true;
        loop {
            match ident(tokens.get(i)).as_deref() {
                Some("spec" | "proof") => exec = false,
                Some("exec" | "open" | "closed" | "const" | "broadcast") => {}
                Some("fn") => break,
                _ => return,
            }
            i += 1;
            if group(tokens.get(i), Delimiter::Parenthesis).is_some() {
                i += 1; // spec(checked), open(crate)
            }
        }
        if !exec {
            return;
        }
        // The body's contents are inside a group, so a `requires` seen before
        // the next `fn` belongs to this signature.
        for token in &tokens[i + 1..] {
            match ident(Some(token)).as_deref() {
                Some("fn") => return,
                Some("requires") => {
                    let name = ident(tokens.get(i + 1)).unwrap_or_default();
                    self.report(
                        "lint.requires-exported",
                        token,
                        format!("exported function `{name}` has `requires`"),
                    );
                    return;
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(source: &str) -> Vec<&'static str> {
        lint("t.rs", source).iter().map(|f| f.code).collect()
    }

    #[test]
    fn accepts_allowed_shapes() {
        let source = r#"
            //! docs
            use vstd::prelude::*;
            mod rights;
            pub(crate) mod state;
            verus! {
                #[derive(Clone, Copy, PartialEq, Eq, Structural)]
                pub enum R { A }
                pub open spec fn s(x: u8) -> bool { forall|i: u8| #![auto] i < x ==> !(i > x) }
                pub proof fn p(x: u8) requires x > 0 ensures x != 0 {}
                fn private(x: u8) requires x > 0 {}
                pub(crate) fn internal(x: u8) requires x > 0 {}
                pub fn total(x: bool) -> (y: bool) ensures y == !x { return !(x); }
            }
        "#;
        assert_eq!(codes(source), Vec::<&str>::new());
    }

    #[test]
    fn rejects_code_outside_verus() {
        assert_eq!(codes("pub fn f() {}"), ["lint.outside-verus"]);
        assert_eq!(codes("mod m { }"), ["lint.outside-verus"]);
        assert_eq!(codes("impl T { fn f() {} }"), ["lint.outside-verus"]);
    }

    #[test]
    fn rejects_bypasses() {
        assert!(codes("verus! { #[verifier::external] fn f() {} }").contains(&"lint.attribute"));
        assert!(codes("verus! { #[cfg(x)] fn f() {} }").contains(&"lint.identifier"));
        assert!(codes("#[path = \"../x.rs\"] mod x;").contains(&"lint.attribute"));
        assert!(
            codes("verus! { fn f() { proof { assume(false); } } }").contains(&"lint.identifier")
        );
        assert!(codes("verus! { fn f() -> bool { cfg!(unix) } }").contains(&"lint.macro"));
        assert!(codes("macro_rules! m { () => {} }").contains(&"lint.outside-verus"));
        assert!(codes("verus! { #[derive(Default)] struct G; }").contains(&"lint.attribute"));
    }

    #[test]
    fn rejects_requires_on_exported_exec_functions() {
        for source in [
            "verus! { pub fn f(x: u8) requires x > 0 {} }",
            "verus! { pub exec fn f(x: u8) -> (y: u8) requires x > 0, ensures y == x { x } }",
            "verus! { impl T { pub fn f(&self) requires self.ok() {} } }",
        ] {
            assert_eq!(codes(source), ["lint.requires-exported"], "{source}");
        }
    }
}
