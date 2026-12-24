//! zcage's words for a refusal. Names and paths are quoted, because they can hold any
//! character.

use zcage_authorize::{
    Answer, BACKEND, Decided, Forbidden, INPUTS_MAX, RULES_MAX, Refusal, Source, StoreError,
    Unresolved, Why,
};

/// The file at fault, and what is wrong.
fn forbidden(one: &Forbidden) -> (&'static str, String) {
    match one {
        Forbidden::OfZcage(input) => (
            "resources.json",
            format!("the folder of input {input:?} touches one of zcage's own"),
        ),
        Forbidden::HoldsAnother { input, other } => (
            "resources.json",
            format!("the folder of input {input:?} contains the resource {other:?}"),
        ),
        Forbidden::TooManyRules(count) => (
            "policy.json",
            format!("{count} rules match these inputs, and a launch takes {RULES_MAX} at most"),
        ),
    }
}

/// Why there would be no launch.
pub fn refusal(why: &Why) -> String {
    match why {
        Why::Unsupported => "zcage can start nothing on this system yet".into(),
        Why::NoId => "this computer gave no random number".into(),
        Why::Store(StoreError::Policy(why)) => format!("policy.json: {why}"),
        Why::Store(StoreError::DuplicateName(why)) => format!("the owner's stores: {why}"),
        Why::Store(StoreError::DuplicateKey(name) | StoreError::SameDirectory(name)) => {
            format!("resources.json: {name:?} is the same folder as another resource")
        }
        Why::Store(StoreError::Forbidden(all)) => {
            let mut text = String::new();
            let mut last = "";
            for one in all {
                let (file, fault) = forbidden(one);
                if !text.is_empty() {
                    text += ", and ";
                }
                // The file is named once for all that is wrong in it.
                if file != last {
                    text += &format!("{file}: ");
                    last = file;
                }
                text += &fault;
            }
            text
        }
        Why::Backend(name) => backend(name),
        Why::Profile => "the owner chose another profile".into(),
        Why::Zero(limit) => format!("the limit {limit} is 0"),
        Why::NoInput => "no input was asked for".into(),
        Why::TooManyInputs(count) => {
            format!("{count} inputs were asked for, and a launch takes {INPUTS_MAX} at most")
        }
        Why::TooManyRequired(count) => {
            format!("the profile requires {count} inputs, and a launch takes {INPUTS_MAX} at most")
        }
        Why::Repeated(name) => format!("input {name:?} was asked for twice"),
        Why::Missing(name) => format!("the profile requires input {name:?}"),
        Why::Denied(name) => format!("input {name:?} was not granted"),
        Why::Repository { input, why } => format!("{}: {why}", file_of(input)),
        Why::LeftOut(out) => {
            format!(
                "{} leaves out input {:?}, and nothing starts without it",
                file_of(&out.by),
                out.input
            )
        }
        Why::NoTime => "this computer's clock gave no usable time".into(),
        Why::Expired(name) => format!("the grant for input {name:?} has expired"),
        Why::NotCommitted(_) => "a grant could not be stored".into(),
    }
}

/// Of a launch whose profile names a backend that there is not.
pub const BACKEND_UNSUPPORTED: &str = "backend_unsupported";

pub fn backend(name: &str) -> String {
    format!("the profile names the backend {name:?}, and zcage has only {BACKEND:?}")
}

/// The same for a program.
pub fn code(refusal: &Refusal) -> &'static str {
    why_code(refusal.why())
}

pub fn why_code(why: &Why) -> &'static str {
    match why {
        Why::Unsupported => "platform_unsupported",
        Why::NoId => "no_id",
        Why::Store(StoreError::Forbidden(all)) => match all[..] {
            [Forbidden::TooManyRules(_)] => "too_many_rules",
            _ => "input_forbidden",
        },
        Why::Store(_) => "store_refused",
        Why::Backend(_) => BACKEND_UNSUPPORTED,
        Why::Profile => "other_profile",
        Why::Zero(_) => "limit_is_zero",
        Why::NoInput => "no_input",
        Why::TooManyInputs(_) => "too_many_inputs",
        Why::TooManyRequired(_) => "too_many_required_inputs",
        Why::Repeated(_) => "input_repeated",
        Why::Missing(_) => "required_input_missing",
        Why::Denied(_) => "input_not_granted",
        Why::Repository { .. } => "repository_file_refused",
        Why::LeftOut(_) => "input_left_out",
        Why::NoTime => "no_time",
        Why::Expired(_) => "grant_expired",
        Why::NotCommitted(_) => "grant_not_stored",
    }
}

/// Why this input was not granted in full, for people and for a program.
pub fn denial(decided: &Decided) -> Option<(String, String)> {
    let of_folder = |why: &Unresolved| match why {
        Unresolved::NotNamed => ("not_named", "resources.json has no such name".to_owned()),
        Unresolved::NotAbsolute => ("not_absolute", "its path is relative".to_owned()),
        Unresolved::Link => ("link", "a link is on its path".to_owned()),
        Unresolved::NotADirectory => ("not_a_folder", "it is not a folder".to_owned()),
        Unresolved::Unavailable => ("unavailable", "it is missing or cannot be read".to_owned()),
        Unresolved::Replaced => (
            "replaced",
            "another folder is at its path. Look at what is in it. Only if it is the one you \
             mean, `stat -c '%d %i %W'` on it prints the numbers for resources.json"
                .to_owned(),
        ),
    };
    match (&decided.answer, &decided.unresolved) {
        (Answer::Granted { .. }, _) if decided.in_full() => None,
        (Answer::Granted { .. }, _) => Some((
            "granted_in_part".into(),
            "the policy allows only some of the rights".into(),
        )),
        (Answer::Denied(_), Some(why)) => {
            let (code, text) = of_folder(why);
            Some((code.into(), text))
        }
        (Answer::Denied(reason), None) => {
            let code = snake(&format!("{reason:?}"));
            let text = match code.as_str() {
                "no_common_rights" => "the policy does not allow it".to_owned(),
                other => format!("the policy core says {other}"),
            };
            Some((code, text))
        }
    }
}

/// `NoCommonRights` as `no_common_rights`, the way the audit records have it.
fn snake(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase() && !out.is_empty() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

pub fn source(source: &Source) -> String {
    match source {
        Source::Profile => "the profile".into(),
        Source::Settings => "settings.json".into(),
        Source::Repository(input) => file_of(input),
        Source::Caller => "the caller".into(),
        Source::Default => "zcage's default".into(),
    }
}

pub fn file_of(input: &str) -> String {
    format!("the file .zcage.json of input {input:?}")
}
