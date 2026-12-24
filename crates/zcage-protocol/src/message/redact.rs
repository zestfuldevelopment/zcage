//! Withholds the arguments that look like they hold a credential, before a
//! command is written anywhere (SEC-AUD-006).
//!
//! **This finds some credentials and not all**, and it withholds some arguments
//! that hold none. The rules and their limits are in
//! [the design](../../../../docs/design/zb-m1-evidence.md#2-redaction).

use super::{ARGUMENTS_MAX, Command, Fields, Out};
use std::io;

/// A name that ends in one of these, after case, `-` and `_` are ignored, is a
/// secret's name.
const SECRET_NAMES: [&str; 11] = [
    "password",
    "passwd",
    "secret",
    "secretkey",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "credentials",
    "authorization",
];

/// One argument, as a message, a record or a file may hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Argument {
    Given(String),
    /// It looked like it holds a credential. Only its place is kept.
    Withheld,
}

/// A command with such arguments taken out. Only [`Redacted::of`] and the message
/// reader make one, so the real command cannot be sent in its place by mistake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redacted(Vec<Argument>);

impl Redacted {
    pub fn of(command: &Command) -> Redacted {
        let arguments = command.arguments();
        let mut after_an_option = false;
        let kept = arguments.iter().map(|argument| {
            let withheld = after_an_option || holds(argument);
            after_an_option = secret_option(argument);
            match withheld {
                true => Argument::Withheld,
                false => Argument::Given(argument.clone()),
            }
        });
        Redacted(kept.collect())
    }

    /// What a message holds. `None` if no [`Command`] could have given it.
    pub(super) fn read(arguments: Vec<Argument>) -> Option<Redacted> {
        let program = match arguments.first()? {
            Argument::Given(path) => path.starts_with('/'),
            Argument::Withheld => true,
        };
        let plain = arguments
            .iter()
            .all(|a| !matches!(a, Argument::Given(text) if text.contains('\0')));
        (program && plain && arguments.len() <= ARGUMENTS_MAX).then_some(Redacted(arguments))
    }

    pub fn arguments(&self) -> &[Argument] {
        &self.0
    }
}

const GIVEN: u8 = 0;
const WITHHELD: u8 = 1;

impl Out {
    pub(super) fn argument(&mut self, argument: &Argument) -> io::Result<()> {
        match argument {
            Argument::Given(text) => {
                self.0.push(GIVEN);
                self.text(text)?;
            }
            Argument::Withheld => self.0.push(WITHHELD),
        }
        Ok(())
    }
}

impl Fields<'_> {
    pub(super) fn argument(&mut self) -> Option<Argument> {
        match self.byte()? {
            GIVEN => self.text().map(Argument::Given),
            WITHHELD => Some(Argument::Withheld),
            _ => None,
        }
    }
}

/// Whether the argument holds a credential by itself.
fn holds(argument: &str) -> bool {
    has_token(argument)
        || has_web_token(argument)
        || has_private_key(argument)
        || has_url_credential(argument)
        || gives_a_secret(argument)
        || has_secret_option(argument)
}

fn secret_name(name: &str) -> bool {
    let letters = name.chars().filter(|&c| c != '-' && c != '_');
    let plain: String = letters.flat_map(char::to_lowercase).collect();
    SECRET_NAMES.iter().any(|end| plain.ends_with(end))
}

/// An option such as `--token`, whose value comes after it.
fn secret_option(word: &str) -> bool {
    word.starts_with('-') && !word.contains('=') && secret_name(word)
}

/// Such an option and its value in one argument, as in a script.
fn has_secret_option(argument: &str) -> bool {
    let mut words = argument.split_whitespace().peekable();
    while let Some(word) = words.next() {
        if secret_option(word) && words.peek().is_some() {
            return true;
        }
    }
    false
}

/// `name=value` or `name: value` with a secret's name. `::` is neither.
fn gives_a_secret(argument: &str) -> bool {
    let bytes = argument.as_bytes();
    let quotes = ['"', '\''];
    bytes.iter().enumerate().any(|(at, &mark)| {
        let next = bytes.get(at + 1);
        let path = mark == b':' && (next == Some(&b':') || at > 0 && bytes[at - 1] == b':');
        if (mark != b'=' && mark != b':') || path {
            return false;
        }
        let before = argument[..at].trim_end_matches(quotes);
        let part = |c: char| c.is_alphanumeric() || c == '-' || c == '_';
        let name = before.rsplit(|c| !part(c)).next().unwrap_or_default();
        let value = argument[at + 1..].trim_start().trim_start_matches(quotes);
        !value.is_empty() && secret_name(name)
    })
}

/// Whether a word starts here: at the start, or after neither letter nor digit.
/// So `task-runner` does not start an `sk-`.
fn starts_a_word(text: &str, at: usize) -> bool {
    let before = text[..at].chars().next_back();
    !before.is_some_and(char::is_alphanumeric)
}

/// Whether `text` begins with `count` bytes that are all `allowed`.
fn begins_with(text: &str, count: usize, allowed: fn(u8) -> bool) -> bool {
    text.len() >= count && text.bytes().take(count).all(allowed)
}

/// Whether `prefix` starts a word somewhere, with `rest` true of what follows.
fn after(text: &str, prefix: &str, rest: impl Fn(&str) -> bool) -> bool {
    text.match_indices(prefix)
        .any(|(at, _)| starts_a_word(text, at) && rest(&text[at + prefix.len()..]))
}

/// A token of a known shape.
fn has_token(text: &str) -> bool {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let dashed = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let slack = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    let capital = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();

    let github = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];
    let github = github
        .iter()
        .any(|p| after(text, p, |rest| begins_with(rest, 20, word)));
    let slack = ["xoxa-", "xoxb-", "xoxp-"]
        .iter()
        .any(|p| after(text, p, |rest| begins_with(rest, 10, slack)));
    let key_id = ["AKIA", "ASIA"].iter().any(|p| {
        after(text, p, |rest| {
            let after = rest.as_bytes().get(16);
            let ends = !after.is_some_and(u8::is_ascii_alphanumeric);
            begins_with(rest, 16, capital) && ends
        })
    });
    let bearer = after(&text.to_ascii_lowercase(), "bearer ", |rest| {
        let value = rest.chars().take_while(|c| !c.is_whitespace());
        value.take(8).count() == 8
    });
    github || slack || key_id || bearer || after(text, "sk-", |r| begins_with(r, 20, dashed))
}

/// Three parts with dots between, the first of which starts with `eyJ`.
fn has_web_token(text: &str) -> bool {
    let inside = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    text.split(|c| !inside(c)).any(|run| {
        let parts: Vec<&str> = run.split('.').collect();
        parts.windows(3).any(|three| {
            let head = three[0];
            let starts = head
                .match_indices("eyJ")
                .find(|&(at, _)| starts_a_word(head, at));
            starts.is_some_and(|(at, _)| head.len() - at >= 10)
                && three[1].len() >= 10
                && three[2].len() >= 10
        })
    })
}

fn has_private_key(text: &str) -> bool {
    text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----")
}

/// A URL with a password before the `@`, or a web one with anything there.
fn has_url_credential(text: &str) -> bool {
    text.match_indices("://").any(|(at, mark)| {
        let in_scheme = |c: char| c.is_ascii_alphanumeric() || "+.-".contains(c);
        let scheme = text[..at]
            .rsplit(|c| !in_scheme(c))
            .next()
            .unwrap_or_default();
        let ends = |c: char| c.is_whitespace() || "/?#\"'".contains(c);
        let host = text[at + mark.len()..]
            .split(ends)
            .next()
            .unwrap_or_default();
        let Some((user, _)) = host.rsplit_once('@') else {
            return false;
        };
        let password = user.split_once(':').is_some_and(|(_, p)| !p.is_empty());
        let scheme = scheme.to_ascii_lowercase();
        let web = scheme.ends_with("http") || scheme.ends_with("https");
        !scheme.is_empty() && (password || web && !user.is_empty())
    })
}
