//! Find which function a diagnostic belongs to. Verus reports which functions
//! failed and which clauses failed, but not how they pair up. The primary span
//! of each error lies inside the failing function: the clause for a
//! postcondition, the call for a precondition, the statement otherwise.

use proc_macro2::{Delimiter, LineColumn, TokenStream, TokenTree};
use std::path::Path;

#[derive(Debug)]
pub struct Function {
    /// As Verus names it, such as `core::module::Type::method`.
    pub name: String,
    /// Relative to the crate directory.
    file: String,
    start: (usize, usize),
    end: (usize, usize),
}

/// The innermost function of `file` containing this 1-based line and column.
pub fn owner<'a>(
    functions: &'a [Function],
    file: &str,
    line: usize,
    column: usize,
) -> Option<&'a Function> {
    let at = (line, column.checked_sub(1)?);
    functions
        .iter()
        .filter(|f| f.file == file && f.start <= at && at < f.end)
        .max_by_key(|f| f.start)
}

/// Every function in one source file. `root` is the crate's library root.
pub fn functions(
    crate_name: &str,
    root: &Path,
    file: &Path,
    source: &str,
) -> Result<Vec<Function>, String> {
    let tokens: TokenStream = source
        .parse()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let mut path = vec![crate_name.to_string()];
    if file != root {
        let module = file.strip_prefix("src").unwrap_or(file).with_extension("");
        path.extend(
            module
                .iter()
                .map(|part| part.to_string_lossy().into_owned())
                .filter(|part| part != "mod"),
        );
    }
    let mut found = Vec::new();
    walk(
        &tokens.into_iter().collect::<Vec<_>>(),
        &file.display().to_string(),
        &mut path,
        &mut found,
    );
    Ok(found)
}

fn ident(token: Option<&TokenTree>) -> Option<String> {
    match token {
        Some(TokenTree::Ident(name)) => Some(name.to_string()),
        _ => None,
    }
}

fn brace(token: Option<&TokenTree>) -> bool {
    matches!(token, Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace)
}

fn position(at: LineColumn) -> (usize, usize) {
    (at.line, at.column)
}

/// The body is the first brace group that does not continue a signature clause,
/// as the braces of `if a { b } else { c },` or `r == S { v: 1 },` do.
fn body_end(tokens: &[TokenTree]) -> Option<(usize, usize)> {
    for (i, token) in tokens.iter().enumerate() {
        match token {
            TokenTree::Punct(p) if p.as_char() == ';' => return Some(position(p.span().end())),
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => {
                let next = tokens.get(i + 1);
                let continues = brace(next)
                    || matches!(next, Some(TokenTree::Punct(p)) if p.as_char() != '#')
                    || matches!(
                        ident(next).as_deref(),
                        Some("else" | "requires" | "ensures" | "decreases" | "returns")
                    );
                if !continues {
                    return Some(position(g.span().end()));
                }
            }
            _ => {}
        }
    }
    None
}

/// The type an `impl` block is for: the last path segment before any generics.
fn impl_type(header: &[TokenTree]) -> String {
    let after_for = header
        .iter()
        .position(|t| ident(Some(t)).as_deref() == Some("for"))
        .map_or(0, |i| i + 1);
    let mut depth = 0usize;
    let mut name = String::new();
    for token in &header[after_for..] {
        match token {
            TokenTree::Punct(p) if p.as_char() == '<' => depth += 1,
            TokenTree::Punct(p) if p.as_char() == '>' => depth = depth.saturating_sub(1),
            TokenTree::Ident(i) if depth == 0 => {
                if *i == "where" {
                    break;
                }
                name = i.to_string();
            }
            _ => {}
        }
    }
    name
}

fn walk(tokens: &[TokenTree], file: &str, path: &mut Vec<String>, found: &mut Vec<Function>) {
    let mut i = 0;
    while i < tokens.len() {
        let word = ident(tokens.get(i));
        // `mod name { }` and `impl .. { }` extend the path of what they hold.
        let scope = match word.as_deref() {
            Some("mod") if brace(tokens.get(i + 2)) => {
                ident(tokens.get(i + 1)).map(|name| (name, i + 2))
            }
            Some("impl") => (i + 1..tokens.len())
                .find(|&j| brace(tokens.get(j)))
                .map(|j| (impl_type(&tokens[i + 1..j]), j)),
            _ => None,
        };
        if let Some((name, at)) = scope {
            if let TokenTree::Group(g) = &tokens[at] {
                path.push(name);
                walk(
                    &g.stream().into_iter().collect::<Vec<_>>(),
                    file,
                    path,
                    found,
                );
                path.pop();
            }
            i = at + 1;
            continue;
        }
        if word.as_deref() == Some("fn") {
            if let (Some(name), Some(end)) = (ident(tokens.get(i + 1)), body_end(&tokens[i + 2..]))
            {
                found.push(Function {
                    name: format!("{}::{name}", path.join("::")),
                    file: file.to_string(),
                    start: position(tokens[i].span().start()),
                    end,
                });
            }
        }
        if let TokenTree::Group(g) = &tokens[i] {
            walk(
                &g.stream().into_iter().collect::<Vec<_>>(),
                file,
                path,
                found,
            );
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "verus! {
pub fn first(x: bool) -> (r: u8)
    ensures
        r == if x { 1u8 } else { 2u8 },
        r == (S { v: r }).v,
        r > 0
{
    if x { 1 } else { 2 }
}
struct S { v: u8 }
impl S {
    fn method(&self) -> (r: u8) ensures r == self.v { self.v }
}
mod inner {
    pub proof fn nested() ensures true {}
}
}
";

    fn owner_of(line: usize, column: usize) -> Option<String> {
        let lib = Path::new("src/lib.rs");
        let found = functions("c", lib, lib, SOURCE).unwrap();
        owner(&found, "src/lib.rs", line, column).map(|f| f.name.clone())
    }

    #[test]
    fn finds_the_function_around_clauses_and_bodies() {
        for line in [4, 5, 6, 8] {
            assert_eq!(owner_of(line, 9).as_deref(), Some("c::first"), "{line}");
        }
        assert_eq!(owner_of(10, 1), None);
        assert_eq!(owner_of(12, 41).as_deref(), Some("c::S::method"));
        assert_eq!(owner_of(15, 34).as_deref(), Some("c::inner::nested"));
    }

    #[test]
    fn names_functions_in_module_files() {
        let found = functions(
            "c",
            Path::new("src/lib.rs"),
            Path::new("src/a/mod.rs"),
            "verus! { fn f() {} }",
        )
        .unwrap();
        assert_eq!(found[0].name, "c::a::f");
    }
}
