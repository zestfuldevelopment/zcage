//! Source rules for a proved crate. Verus reports success for code it never
//! checked, so anything that can hide code from it is rejected here. These are
//! allowlists where possible. Extending one is a reviewed change to this file.

use crate::finding::Finding;
use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Words that make Verus trust something it did not check. Banned.
pub const ASSUMPTIONS: &[&str] = &[
    "admit",
    "assume",
    "assume_new",
    "assume_specification",
    "axiom",
    "exec_allows_no_decreases_clause",
    "external",
    "external_body",
    "external_fn_specification",
    "external_trait_impl",
    "external_trait_specification",
    "external_type_specification",
    "uninterp",
    "unsafe",
    "verifier",
];

const BANNED: &[&str] = &[
    "cfg",
    "cfg_attr",
    "extern",
    "include",
    "include_bytes",
    "include_str",
    "isize",
    "trait",
    "usize",
    "verus_keep_ghost",
];

/// What the core may call or name in a path, besides what it declares itself
/// (SEC-PLAT-001). Anything a platform can change is reached by name: type sizes
/// and layouts, addresses, byte order, the bits of a `usize`.
const CALLABLE: &[&str] = &["Some", "is_some", "iter", "len"];

/// Library names that need no import. Declaring one in the core does not make it
/// callable: outside that module the name still means the library's.
const LIBRARY: &[&str] = &[
    "align_of",
    "align_of_val",
    "alloc",
    "core",
    "size_of",
    "size_of_val",
    "std",
    "vstd",
];

/// The only cast targets. Both are ghost types. A cast to a number would let a
/// `usize` in without its name, as in `!v.len() as u64`.
const CASTS: &[&str] = &["int", "nat"];

/// Words before a parenthesis that are not calls, besides `BEFORE_NOT`.
const NOT_CALLS: &[&str] = &[
    "Self", "as", "assert", "closed", "crate", "fn", "for", "impl", "is", "matches", "open", "pub",
    "spec",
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

/// Check every file of a crate together: what one declares, another may call.
pub fn lint(sources: &[(String, String)]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut parsed = Vec::new();
    let mut declared = BTreeSet::new();
    for (file, source) in sources {
        match source.parse::<TokenStream>() {
            Ok(tokens) => {
                let tokens: Vec<TokenTree> = tokens.into_iter().collect();
                declare(&tokens, &mut declared);
                parsed.push((file, tokens));
            }
            Err(error) => findings.push(Finding::new("lint.parse", format!("{file}: {error}"))),
        }
    }
    declared.retain(|name| !LIBRARY.contains(&name.as_str()));
    for (file, tokens) in parsed {
        let mut lint = Lint {
            file,
            declared: &declared,
            in_attribute: false,
            findings: Vec::new(),
        };
        lint.top_level(&tokens);
        findings.extend(lint.findings);
    }
    findings
}

/// Where a file uses a word from `ASSUMPTIONS`.
pub fn assumptions(file: &str, source: &str) -> Vec<Value> {
    fn walk(file: &str, tokens: TokenStream, found: &mut Vec<Value>) {
        for token in tokens {
            match token {
                TokenTree::Ident(name) => {
                    let line = name.span().start().line;
                    let name = name.to_string();
                    if ASSUMPTIONS.contains(&name.strip_prefix("r#").unwrap_or(&name)) {
                        found.push(json!({ "file": file, "line": line, "word": name }));
                    }
                }
                TokenTree::Group(group) => walk(file, group.stream(), found),
                _ => {}
            }
        }
    }
    let mut found = Vec::new();
    // Source that does not parse is a finding of its own.
    walk(file, source.parse().unwrap_or_default(), &mut found);
    found
}

/// Collect the functions, types, enum variants, constants and modules declared.
fn declare(tokens: &[TokenTree], declared: &mut BTreeSet<String>) {
    for (i, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Ident(keyword) => {
                let keyword = keyword.to_string();
                let declares = ["const", "enum", "fn", "mod", "struct", "type"];
                let Some(name) = ident(tokens.get(i + 1)) else {
                    continue;
                };
                if !declares.contains(&keyword.as_str()) {
                    continue;
                }
                declared.insert(name);
                let body = tokens[i..]
                    .iter()
                    .find_map(|t| group(Some(t), Delimiter::Brace));
                if let (true, Some(body)) = (keyword == "enum", body) {
                    let mut starts = true;
                    for token in &body {
                        match token {
                            TokenTree::Ident(variant) if starts => {
                                declared.insert(variant.to_string());
                                starts = false;
                            }
                            TokenTree::Punct(p) if p.as_char() == ',' => starts = true,
                            _ => {}
                        }
                    }
                }
            }
            TokenTree::Group(g) => {
                declare(&g.stream().into_iter().collect::<Vec<_>>(), declared);
            }
            _ => {}
        }
    }
}

struct Lint<'a> {
    file: &'a str,
    declared: &'a BTreeSet<String>,
    in_attribute: bool,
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

    /// An import may name only this crate, or be `use vstd::prelude::*;`. Returns
    /// where it ends.
    fn import(&mut self, tokens: &[TokenTree], start: usize) -> usize {
        let end = (start..tokens.len())
            .find(|&i| is_punct(tokens.get(i), ';'))
            .unwrap_or(tokens.len());
        let path: Vec<String> = tokens[start + 1..end]
            .iter()
            .map(|t| t.to_string())
            .collect();
        let own = path
            .first()
            .is_some_and(|root| root == "crate" || self.declared.contains(root));
        let path = path.concat();
        if path != "vstd::prelude::*" && !own {
            let message = format!("`use {path}` is not from this crate or the vstd prelude");
            self.report("lint.import", &tokens[start], message);
        }
        end
    }

    /// A name in a path or before a call must be declared here or be in
    /// `CALLABLE`.
    fn callable(&mut self, token: &TokenTree, name: &str) {
        // The banned words have a finding of their own.
        let known = self.declared.contains(name)
            || [CALLABLE, NOT_CALLS, BEFORE_NOT, BANNED, ASSUMPTIONS]
                .iter()
                .any(|list| list.contains(&name));
        if !known {
            let message = format!("`{name}` is neither declared in the core nor allowed");
            self.report("lint.external-name", token, message);
        }
    }

    /// Forms that can bring in something the platform decides (SEC-PLAT-001).
    fn platform(&mut self, tokens: &[TokenTree], i: usize) {
        let token = &tokens[i];
        let path = |i: usize| is_punct(tokens.get(i), ':') && is_punct(tokens.get(i + 1), ':');
        let next = ident(tokens.get(i + 1));
        let mutability = matches!(next.as_deref(), Some("const" | "mut"));
        match token {
            TokenTree::Ident(name) => {
                let name = name.to_string();
                let plain = name.strip_prefix("r#").unwrap_or(&name);
                if path(i + 1) || group(tokens.get(i + 1), Delimiter::Parenthesis).is_some() {
                    self.callable(token, plain);
                }
                if plain == "raw" && mutability {
                    self.report("lint.pointer", token, "raw borrow".into());
                }
                if plain == "as" && !next.as_deref().is_some_and(|to| CASTS.contains(&to)) {
                    let message = format!("only casts to {CASTS:?} are allowed");
                    self.report("lint.cast", token, message);
                }
            }
            TokenTree::Punct(p) if p.as_char() == '*' && mutability => {
                self.report("lint.pointer", token, "raw pointer type".into());
            }
            // `<u64>::BITS` and `::core::mem` have no name to look up.
            TokenTree::Punct(_)
                if path(i) && ident(i.checked_sub(1).and_then(|i| tokens.get(i))).is_none() =>
            {
                self.report(
                    "lint.external-name",
                    token,
                    "path without a plain name before it".into(),
                );
            }
            _ => {}
        }
    }

    fn walk(&mut self, tokens: &[TokenTree]) {
        let mut import_end = 0;
        let mut attribute_at = usize::MAX;
        for (i, token) in tokens.iter().enumerate() {
            if ident(Some(token)).as_deref() == Some("use") {
                import_end = self.import(tokens, i);
            }
            if i >= import_end && !self.in_attribute {
                self.platform(tokens, i);
            }
            match token {
                TokenTree::Ident(name) => {
                    let name = name.to_string();
                    let plain = name.strip_prefix("r#").unwrap_or(&name);
                    if BANNED.contains(&plain) || ASSUMPTIONS.contains(&plain) {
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
                        attribute_at = bracket;
                        self.attribute(token, &attribute);
                    }
                }
                TokenTree::Group(g) => {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    // Attributes have an allowlist of their own.
                    let outer = self.in_attribute;
                    self.in_attribute |= i == attribute_at;
                    self.walk(&inner);
                    self.in_attribute = outer;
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
        let source = ("t.rs".to_string(), source.to_string());
        lint(&[source]).iter().map(|f| f.code).collect()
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
            "verus! { impl T { pub fn f(&self) requires self.ok {} } }",
        ] {
            assert_eq!(codes(source), ["lint.requires-exported"], "{source}");
        }
    }

    #[test]
    fn rejects_what_the_platform_decides() {
        for (body, code) in [
            ("fn f() { size_of_val(&x) }", "lint.external-name"),
            ("fn f() { align_of_val(&x) }", "lint.external-name"),
            ("fn f() { arch_word_bits() }", "lint.external-name"),
            ("fn f() { x.to_ne_bytes() }", "lint.external-name"),
            ("fn f() { v.as_ptr() }", "lint.external-name"),
            ("fn f() { <u64>::BITS }", "lint.external-name"),
            ("fn f() { ::core::mem::swap }", "lint.external-name"),
            ("fn f() { &raw const x }", "lint.pointer"),
            ("fn f(p: *mut u8) {}", "lint.pointer"),
            ("fn f() { x as _ }", "lint.cast"),
            ("use vstd::layout::*;", "lint.import"),
            ("fn core() {} use core::mem::swap;", "lint.import"),
        ] {
            let source = format!("verus! {{ {body} }}");
            assert!(
                codes(&source).contains(&code),
                "{source}: {:?}",
                codes(&source)
            );
        }
    }

    #[test]
    fn one_file_may_call_what_another_declares() {
        let file = |name: &str, text: &str| (name.to_string(), text.to_string());
        let caller = file("a.rs", "use crate::b::*; verus! { fn f() { g(E::V(1)); } }");
        let declared = file(
            "b.rs",
            "verus! { pub fn g(e: E) {} pub enum E { U, V(u8) } }",
        );
        assert_eq!(lint(std::slice::from_ref(&caller)).len(), 3);
        assert!(lint(&[caller, declared]).is_empty());
    }
}
