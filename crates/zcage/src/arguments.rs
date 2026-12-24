//! The arguments of `zcage settings`.

use std::ffi::OsString;
use zcage_authorize::{Messages, SomeLimits};

pub const USAGE: &str = "\
Usage: zcage settings [options]

Shows which settings apply to a launch, and where each comes from. Nothing is
started, and nothing is recorded.

  --input <name>            an input of the launch. May be given more than once
  --profile <name>          the profile. Only the one that the owner chose is allowed
  --limit <name>=<number>   a lower limit, such as wall_ms=60000
  --messages <text|json>    how zcage writes this
";

/// What the caller wants.
#[derive(Debug, Default)]
pub struct Wanted {
    pub inputs: Vec<String>,
    pub profile: Option<String>,
    pub limits: SomeLimits,
    pub messages: Option<Messages>,
}

/// `None` if the caller asks for help.
pub fn read(arguments: &[OsString]) -> Result<Option<Wanted>, String> {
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
    Ok(Some(wanted))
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
