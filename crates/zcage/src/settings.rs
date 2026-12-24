//! `zcage settings`: which value of each setting applies, and where it comes from
//! (SEC-CFG-001). It asks the core as a launch does, starts nothing and records nothing.

use crate::Said;
use crate::arguments::Wanted;
use crate::words;
use serde_json::{Value, json};
use std::fmt::Write;
use zcage_authorize::{
    Applied, Asked, Decided, LaunchOrder, Messages, Report, Source, Store, Unusable, authorize_as,
    report,
};

const FORMAT: &str = "zcage.settings-report/v1alpha1";

/// Everything that is said about one launch.
struct Found {
    report: Report,
    /// What of the profile this version of zcage cannot enforce.
    unsupported: Vec<String>,
    /// Each input with why it was not granted, if it was not.
    inputs: Vec<(String, Option<(String, String)>)>,
    /// For a program and for people.
    refused: Option<(&'static str, String)>,
}

pub fn run(wanted: &Wanted, load: &dyn Fn() -> Result<Store, Unusable>) -> Said {
    let store = match load() {
        Ok(store) => store,
        // The owner's own choice is not known then.
        Err(why) => {
            let messages = wanted.messages.unwrap_or(Messages::Text);
            return refused(messages, "store_refused", &why.to_string());
        }
    };
    let inputs: Vec<&str> = wanted.inputs.iter().map(String::as_str).collect();
    let asked = Asked {
        inputs: &inputs,
        profile: wanted.profile.as_deref(),
        limits: wanted.limits,
        messages: wanted.messages,
    };
    let unsupported = unsupported(&store);
    let mut found = if inputs.is_empty() {
        match report(&store, &asked) {
            Ok(report) => Found {
                report,
                unsupported,
                inputs: Vec::new(),
                refused: None,
            },
            Err(why) => {
                let messages = wanted.messages.or(store.settings().messages);
                let messages = messages.unwrap_or(Messages::Text);
                return refused(messages, words::why_code(&why), &words::refusal(&why));
            }
        }
    } else {
        let (order, report) = authorize_as(&store, &asked);
        let (decisions, why) = match &order {
            Ok(order) => (order.decisions(), (!takes(order)).then(one_input)),
            Err(no) => (
                no.decisions(),
                Some((words::code(no), words::refusal(no.why()))),
            ),
        };
        let each = |d: &Decided| (d.input.clone(), words::denial(d));
        Found {
            inputs: decisions.iter().map(each).collect(),
            report,
            unsupported,
            refused: why,
        }
    };
    if !found.unsupported.is_empty() && found.refused.is_none() {
        let text = "this version of zcage cannot enforce the profile".to_owned();
        found.refused = Some(("profile_unsupported", text));
    }
    Said {
        out: match found.report.messages.value {
            Messages::Text => as_text(&found),
            Messages::Json => as_json(&found),
        },
        err: String::new(),
        code: found.refused.is_some().into(),
    }
}

/// Not a fault in the owner's files or in the inputs.
fn one_input() -> (&'static str, String) {
    let text = "this version of zcage takes one input for each launch";
    ("one_input_only", text.to_owned())
}

#[cfg(target_os = "linux")]
fn takes(order: &LaunchOrder) -> bool {
    zcage_launcher::order::takes(order)
}

#[cfg(not(target_os = "linux"))]
fn takes(_: &LaunchOrder) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn unsupported(store: &Store) -> Vec<String> {
    zcage_launcher::order::unsupported(store)
}

/// Nothing loads there, so nobody asks.
#[cfg(not(target_os = "linux"))]
fn unsupported(_: &Store) -> Vec<String> {
    vec!["linux".to_owned()]
}

/// There is nothing to report but this.
fn refused(messages: Messages, code: &str, text: &str) -> Said {
    let (out, err) = match messages {
        Messages::Text => (String::new(), format!("zcage: {text}\n")),
        Messages::Json => {
            let said = json!({
                "format": FORMAT,
                "refused": { "reason": code, "message": text },
            });
            (format!("{said:#}\n"), String::new())
        }
    };
    Said { out, err, code: 1 }
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn written(messages: Messages) -> &'static str {
    match messages {
        Messages::Text => "text",
        Messages::Json => "json",
    }
}

/// Each setting with its values as text.
fn values(report: &Report) -> Vec<(&'static str, Applied<Value>)> {
    fn each<T: Clone>(from: &Applied<T>, value: impl Fn(T) -> Value) -> Applied<Value> {
        let others = from.others.iter();
        Applied {
            value: value(from.value.clone()),
            from: from.from.clone(),
            others: others
                .map(|(source, v)| (source.clone(), value(v.clone())))
                .collect(),
        }
    }
    let mut all = vec![("messages", each(&report.messages, |m| json!(written(m))))];
    for (name, limit) in &report.limits {
        all.push((name, each(limit, |v| json!(v))));
    }
    all
}

fn plain(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

fn as_text(found: &Found) -> String {
    let report = &found.report;
    let mut lines = vec!["The settings of a launch. Nothing was started or recorded.".to_owned()];
    lines.push("\nThe owner's stores:".to_owned());
    for (n, (path, version)) in report.stores.iter().enumerate() {
        // The policy is always there, but a launch can be refused before it is checked.
        let without = ["was not found valid", "is not there"][usize::from(n > 0)];
        lines.push(format!("  {path:?}  {}", version.unwrap_or(without)));
    }
    if let Some(digest) = &report.policy_revision {
        lines.push(format!("  SHA-256 of the policy: {}", hex(digest)));
    }
    lines.push(format!("\nProfile: {:?}", report.profile));
    for unmet in &found.unsupported {
        lines.push(format!("  this version of zcage needs: {unmet}"));
    }
    lines.push("\nWhat applies:".to_owned());
    for (name, applied) in values(report) {
        let mut line = format!("  {name:<16}{:<14}", plain(&applied.value));
        let _ = write!(line, "from {}", words::source(&applied.from));
        lines.push(line);
        for (source, value) in &applied.others {
            let source = words::source(source);
            lines.push(format!("    no effect: {} from {source}", plain(value)));
        }
    }
    if !report.with_repositories {
        let text = "  No file .zcage.json was read. If an input may be read, its file can \
                    lower these limits and leave out inputs.";
        lines.push(text.to_owned());
    }
    if !found.inputs.is_empty() {
        lines.push("\nInputs:".to_owned());
    }
    for (name, denied) in &found.inputs {
        let said = match denied {
            None => "granted".to_owned(),
            Some((_, why)) => format!("not granted: {why}"),
        };
        lines.push(format!("  {name:?} {said}"));
        for out in report.left_out.iter().filter(|out| out.input == *name) {
            lines.push(format!("    left out by {}", words::file_of(&out.by)));
        }
    }
    for (by, place) in &report.no_input {
        let file = words::file_of(by);
        lines.push(format!(
            "  no effect: /leave_out/{place} in {file} names no input"
        ));
    }
    match &found.refused {
        Some((_, why)) => lines.push(format!("\nA launch would be refused: {why}")),
        None if found.inputs.is_empty() => {}
        None => lines.push("\nzcage would make a launch order for this.".to_owned()),
    }
    lines.join("\n") + "\n"
}

/// Who gave a value, for a program.
fn source(from: &Source) -> Value {
    let kind = |kind: &str| json!({ "kind": kind });
    match from {
        Source::Profile => kind("profile"),
        Source::Settings => kind("settings"),
        Source::Repository(input) => json!({ "kind": "repository", "input": input }),
        Source::Caller => kind("caller"),
        Source::Default => kind("default"),
    }
}

fn as_json(found: &Found) -> String {
    let report = &found.report;
    let stores = report.stores.iter().map(|(path, version)| {
        // A path that is not UTF-8 is shown as well as it can be.
        json!({ "file": path.to_string_lossy(), "format": version })
    });
    let mut settings = serde_json::Map::new();
    for (name, applied) in values(report) {
        let others = applied.others.iter();
        let others = others.map(|(from, value)| json!({ "source": source(from), "value": value }));
        let applied = json!({
            "value": applied.value,
            "source": source(&applied.from),
            "without_effect": others.collect::<Vec<_>>(),
        });
        settings.insert(name.to_owned(), applied);
    }
    let inputs = found.inputs.iter().map(|(name, denied)| {
        let by = report.left_out.iter().filter(|out| out.input == *name);
        json!({
            "name": name,
            "granted": denied.is_none(),
            "reason": denied.as_ref().map(|(code, _)| code),
            "message": denied.as_ref().map(|(_, text)| text),
            "left_out_by": by.map(|out| &out.by).collect::<Vec<_>>(),
        })
    });
    let no_input = report.no_input.iter();
    let no_input =
        no_input.map(|(by, place)| json!({ "input": by, "place": format!("/leave_out/{place}") }));
    let refused = found.refused.as_ref();
    let said = json!({
        "format": FORMAT,
        "stores": stores.collect::<Vec<_>>(),
        "policy_sha256": report.policy_revision.map(|digest| hex(&digest)),
        "profile": report.profile,
        "unsupported": found.unsupported,
        "settings": settings,
        "repository_files_counted": report.with_repositories,
        "inputs": inputs.collect::<Vec<_>>(),
        "leave_out_without_effect": no_input.collect::<Vec<_>>(),
        "refused": refused.map(|(code, text)| json!({ "reason": code, "message": text })),
    });
    format!("{said:#}\n")
}
