//! **The one table** from what the audit's `execution.outcome` can say to the fields
//! of `ended`, on the report channel, and of `zcage.result`. Both take them from
//! here, so they cannot differ.

use super::Token;
use super::line::Json;

/// The audit's `result`. Its list is closed: a new one needs a new version of the
/// audit's format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Terminated,
    NotStarted,
    /// Nobody can say whether it is gone.
    Unresolved,
}

/// How a process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    ExitCode(u32),
    Signal(u8),
}

/// What an outcome and the record of its stop say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub result: Outcome,
    /// `None` if the record has no cause.
    pub cause: Option<Token>,
    /// From the record of the stop. `None` if there is none or it was lost.
    pub trigger: Option<Token>,
    /// What the sandbox reported to zcage.
    pub exit_status: Option<Status>,
    /// What only a process inside said.
    pub reported_exit_status: Option<Status>,
}

/// Who said how it ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reporter {
    Host,
    Workload,
}

/// `result` and what belongs to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    NotStarted {
        cause: Option<Token>,
        /// Written only if the cause is `cancelled`.
        trigger: Option<Token>,
    },
    Terminated {
        cause: Option<Token>,
        /// Written only if the cause is `cancelled`.
        trigger: Option<Token>,
        exit_status: Option<(Status, Reporter)>,
    },
    Unresolved,
}

/// The table.
pub fn end(recorded: &Recorded) -> End {
    let cause = recorded.cause.clone();
    let cancelled = cause.as_ref().is_some_and(is_cancelled);
    let trigger = recorded.trigger.clone().filter(|_| cancelled);
    match recorded.result {
        Outcome::NotStarted => End::NotStarted { cause, trigger },
        Outcome::Terminated => {
            let host = recorded.exit_status.map(|s| (s, Reporter::Host));
            let workload = || {
                let said = recorded.reported_exit_status;
                said.map(|s| (s, Reporter::Workload))
            };
            End::Terminated {
                cause,
                trigger,
                exit_status: host.or_else(workload),
            }
        }
        Outcome::Unresolved => End::Unresolved,
    }
}

fn is_cancelled(cause: &Token) -> bool {
    cause.as_str() == "cancelled"
}

impl End {
    /// **Only this is a success:** it ran, its end was its own, and the sandbox
    /// reported the code 0. On the report channel the output has to be whole too.
    pub fn succeeded(&self) -> bool {
        matches!(
            self,
            End::Terminated {
                cause: Some(cause),
                exit_status: Some((Status::ExitCode(0), Reporter::Host)),
                ..
            } if cause.as_str() == "workload_exit"
        )
    }

    pub(super) fn members(&self) -> Vec<(&'static str, Json<'_>)> {
        let (result, cause, trigger) = match self {
            End::NotStarted { cause, trigger } => ("not_started", cause, trigger),
            End::Terminated { cause, trigger, .. } => ("terminated", cause, trigger),
            End::Unresolved => return vec![("result", Json::from("unresolved"))],
        };
        let mut all = vec![("result", Json::from(result)), ("cause", name(cause))];
        if cause.as_ref().is_some_and(is_cancelled) {
            all.push(("trigger", name(trigger)));
        }
        if let End::Terminated { exit_status, .. } = self {
            all.push(("exit_status", exit_status.map_or(Json::Null, status)));
        }
        all
    }
}

fn name(token: &Option<Token>) -> Json<'_> {
    token
        .as_ref()
        .map_or(Json::Null, |token| Json::from(token.as_str()))
}

fn status<'a>((status, reporter): (Status, Reporter)) -> Json<'a> {
    let (kind, value) = match status {
        Status::ExitCode(code) => ("exit_code", ("code", Json::Number(code.into()))),
        Status::Signal(signal) => ("signal", ("signal", Json::Number(signal.into()))),
    };
    let by = match reporter {
        Reporter::Host => "host",
        Reporter::Workload => "workload",
    };
    Json::Object(vec![
        ("kind", Json::from(kind)),
        value,
        ("reported_by", Json::from(by)),
    ])
}
