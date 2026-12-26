//! The arguments of `zcage`.

use crate::{audit, result};
use std::ffi::OsString;
use std::time::Duration;
use zcage_authorize::{Messages, SomeLimits};

pub const USAGE: &str = "\
Usage: zcage settings [options]

Shows which settings apply to a launch, and where each comes from. Nothing is
started, and nothing is recorded.

  --input <name>            an input of the launch. May be given more than once
  --profile <name>          the profile. Only the one that the owner chose is allowed
  --limit <name>=<number>   a lower limit, such as wall_ms=60000
  --messages <text|json>    how zcage writes this

Usage: zcage audit read <request ID> [--json]

Shows the command that was recorded for a launch of your own. The collector
records each such read.

Usage: zcage result <request ID> [--json] [--wait <seconds>]

Shows how a launch of your own ended, as far as the audit records tell it. The
exit status is 0 only if the task ran and ended with the code 0.

  --wait <seconds>          1 to 60: while the answer is open, ask again
";

/// What the caller wants.
#[derive(Debug, Default)]
pub struct Wanted {
    pub inputs: Vec<String>,
    pub profile: Option<String>,
    pub limits: SomeLimits,
    pub messages: Option<Messages>,
}

#[derive(Debug)]
pub(crate) enum Command {
    Settings(Wanted),
    AuditRead(audit::Wanted),
    Result(result::Wanted),
}

/// `None` if the caller asks for help.
pub(crate) fn read(arguments: &[OsString]) -> Result<Option<Command>, String> {
    let mut words = Vec::new();
    for argument in arguments {
        let word = argument.to_str();
        words.push(word.ok_or_else(|| format!("{argument:?} is not valid UTF-8"))?);
    }
    if words.iter().any(|word| matches!(*word, "--help" | "-h")) {
        return Ok(None);
    }
    let mut words = words.into_iter();
    match words.next() {
        Some("settings") => {}
        Some("audit") => return audit_read(words).map(|w| Some(Command::AuditRead(w))),
        Some("result") => {
            let (request, json, wait) = one_request("result", words)?;
            let wait = wait.unwrap_or(Duration::ZERO);
            return Ok(Some(Command::Result(result::Wanted {
                request,
                json,
                wait,
            })));
        }
        Some(other) => return Err(format!("there is no command {other:?}")),
        None => return Err("no command".to_owned()),
    }
    let mut wanted = Wanted::default();
    while let Some(option) = words.next() {
        if !["--input", "--profile", "--limit", "--messages"].contains(&option) {
            return Err(format!("there is no option {option:?}"));
        }
        let value = words.next();
        let value = value.ok_or_else(|| format!("{option} has no value"))?;
        let twice = match option {
            "--input" => {
                wanted.inputs.push(value.to_owned());
                false
            }
            "--profile" => wanted.profile.replace(value.to_owned()).is_some(),
            "--limit" => limit(&mut wanted.limits, value)?,
            _ => {
                let messages = match value {
                    "text" => Messages::Text,
                    "json" => Messages::Json,
                    _ => return Err(format!("--messages is neither text nor json: {value:?}")),
                };
                wanted.messages.replace(messages).is_some()
            }
        };
        if twice {
            return Err(format!("{option} {value:?} is there twice"));
        }
    }
    Ok(Some(Command::Settings(wanted)))
}

/// What follows `audit`.
fn audit_read<'a>(mut words: impl Iterator<Item = &'a str>) -> Result<audit::Wanted, String> {
    match words.next() {
        Some("read") => {}
        Some(other) => return Err(format!("there is no command \"audit {other}\"")),
        None => return Err("audit what? There is only \"audit read\"".to_owned()),
    }
    let (request, json, _) = one_request("audit read", words)?;
    Ok(audit::Wanted { request, json })
}

/// What a command about one request takes: its ID and `--json`, and for
/// `result` also `--wait`.
fn one_request<'a>(
    command: &str,
    mut words: impl Iterator<Item = &'a str>,
) -> Result<(u128, bool, Option<Duration>), String> {
    let (mut request, mut json, mut wait) = (None, false, None);
    while let Some(word) = words.next() {
        match word {
            "--wait" if command == "result" => {
                let value = words.next();
                let value = value.ok_or_else(|| "--wait has no value".to_owned())?;
                if wait.replace(seconds(value)?).is_some() {
                    return Err("--wait is there twice".to_owned());
                }
            }
            "--json" if !json => json = true,
            "--json" => return Err("--json is there twice".to_owned()),
            _ if word.starts_with('-') => return Err(format!("there is no option {word:?}")),
            _ if request.is_some() => return Err("only one request ID is taken".to_owned()),
            _ => {
                let id = audit::request_id(word);
                request = Some(id.ok_or_else(|| format!("this is no request ID: {word:?}"))?);
            }
        }
    }
    let request = request.ok_or_else(|| format!("{command} needs a request ID"))?;
    Ok((request, json, wait))
}

/// The time of `--wait`.
fn seconds(text: &str) -> Result<Duration, String> {
    // `parse` would also take a plus sign, and zeros in front.
    let plain = !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit());
    let seconds = text.parse().ok().filter(|s| plain && (1..=60).contains(s));
    let wrong = || format!("--wait is not a number of seconds from 1 to 60: {text:?}");
    seconds.map(Duration::from_secs).ok_or_else(wrong)
}

/// Sets one limit, and says whether it was set before.
fn limit(limits: &mut SomeLimits, text: &str) -> Result<bool, String> {
    let wrong = || format!("--limit is not <name>=<number>: {text:?}");
    let (name, number) = text.split_once('=').ok_or_else(wrong)?;
    // `parse` would also take a plus sign.
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(wrong());
    }
    let large = || number.parse::<u64>().map_err(|_| wrong());
    let small = || number.parse::<u32>().map_err(|_| wrong());
    Ok(match name {
        "cpu_thousandths" => limits.cpu_thousandths.replace(small()?).is_some(),
        "memory_bytes" => limits.memory_bytes.replace(large()?).is_some(),
        "processes" => limits.processes.replace(small()?).is_some(),
        "scratch_bytes" => limits.scratch_bytes.replace(large()?).is_some(),
        "wall_ms" => limits.wall_ms.replace(small()?).is_some(),
        "input_bytes" => limits.input_bytes.replace(large()?).is_some(),
        "input_entries" => limits.input_entries.replace(small()?).is_some(),
        _ => return Err(format!("there is no limit {name:?}")),
    })
}
