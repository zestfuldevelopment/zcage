//! The first message of a connection (SEC-PLAT-007, SEC-AUTH-002). A question about the
//! caller's own launches is answered here, **and nothing is settled, taken or made for
//! it.** A launch is handed on.

use crate::answers::Desk;
use crate::channel::Channel;
use crate::launch_file::Folder;
use crate::stops::Stops;
use crate::task::note;
use std::io;
use std::time::Instant;
use zcage_protocol::message::own::{Answer, Opening, Question};
use zcage_protocol::message::{Launch, Left, Reason, Reply, Unread};
use zcage_protocol::time::ANSWER;

/// Greets and reads what the caller wants. `Some`: a launch, to go on with. `None`: there
/// is nothing more to do on this connection.
///
/// `folders` opens the launch files and the marks of stops, only for a question. The user
/// whose launches are meant is the one that the kernel names.
pub fn first(
    channel: &mut Channel,
    folders: impl FnOnce() -> io::Result<(Folder, Stops)>,
) -> io::Result<Option<Box<Launch>>> {
    match channel.greet() {
        Ok(()) => {}
        // It was told our version, and may not understand anything else.
        Err(Unread::Version(theirs)) => {
            note("refused", Reason::VersionUnknown.name());
            note("the launcher's version", theirs);
            return Ok(None);
        }
        Err(why) => {
            note("no greeting", format!("{why:?}"));
            return Ok(None);
        }
    }
    match channel.opening() {
        Ok(Opening::Launch(launch)) => Ok(Some(launch)),
        Ok(Opening::Question(question)) => answer(channel, question, folders).map(|()| None),
        Err(Unread::Closed) => Ok(None),
        // Nothing answers a check yet.
        Ok(Opening::Check(_)) | Err(_) => refuse(channel, Reason::InvalidOrder).map(|()| None),
    }
}

/// Tells the launcher that nothing was started, when nothing has been made.
pub(crate) fn refuse(channel: &Channel, reason: Reason) -> io::Result<()> {
    note("refused", reason.name());
    channel.reply(Reply::Refused(reason, Left::NOTHING), &[])
}

fn answer(
    channel: &Channel,
    question: Question,
    folders: impl FnOnce() -> io::Result<(Folder, Stops)>,
) -> io::Result<()> {
    let caller = channel.caller()?;
    let until = Instant::now() + ANSWER;
    let answer = match folders() {
        Ok((launches, stops)) => {
            let desk = Desk {
                launches: &launches,
                stops: &stops,
            };
            let answered = desk.answer(caller, question, until);
            for line in answered.log {
                note("asked", line);
            }
            answered.answer
        }
        Err(e) => {
            note("the launches", e);
            Answer::NotAnswered
        }
    };
    // Who asked may be gone. There is nothing to clean up.
    if let Err(e) = channel.answer(&answer) {
        note("the caller was not told", e);
    }
    Ok(())
}
