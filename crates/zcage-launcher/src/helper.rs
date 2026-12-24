//! One launch through the helper, seen from the caller's side (SEC-ISO-005,
//! SEC-PLAT-006).

use crate::inputs::{self, Unsent, Why};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};
use std::fs::File;
use std::io::{self, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::thread;
use zcage_protocol::message::{
    Ask, Ending, Launch, Reason, Reply, decode_reply_message, write_ask,
};
use zcage_protocol::stream::{Caps, Name, Sender};

/// How deep an input may be, with the folder that is named after it.
const DEPTH: u32 = 64;

/// How a launch went.
#[derive(Debug)]
pub enum End {
    /// It was started, and this is how it ended.
    Ended(Ending),
    /// The helper refused. Nothing ran.
    Refused(Reason),
    /// The caller's input could not be sent. Nothing ran.
    InputNotSent(Unsent),
    /// The helper went away or said something unexpected. If `started`, the task
    /// may have run, and nobody can say how it ended. Never a success.
    Lost { started: bool },
}

/// Where the workload's output goes. It is untrusted bytes.
pub struct Output<O, E> {
    pub stdout: O,
    pub stderr: E,
}

/// Runs `order` over the one input `folder`. `going_ahead` is called when every
/// limit is in force and before the workload starts. If it fails, nothing starts.
pub fn launch(
    helper: UnixStream,
    order: Launch,
    folder: BorrowedFd,
    output: Output<impl Write + Send, impl Write + Send>,
    going_ahead: impl FnOnce() -> io::Result<()>,
) -> End {
    let lost = End::Lost { started: false };
    let name = order.granted.input.clone();
    let mut left = Caps {
        entries: order.limits.input_entries.into(),
        depth: DEPTH,
        bytes: order.limits.input_bytes,
    };
    if write_ask(&mut &helper, &Ask::Launch(Box::new(order))).is_err() {
        return lost;
    }

    let to_writer = match receive(&helper) {
        Ok((Reply::SendInput, handles)) => match <[OwnedFd; 1]>::try_from(handles) {
            Ok([only]) => File::from(only),
            Err(_) => return lost,
        },
        Ok((Reply::Refused(reason), _)) => return End::Refused(reason),
        _ => return lost,
    };
    let mut to = Sender::new(to_writer);
    // A policy's name is never a path, so it is always one name here.
    let Some(name) = Name::new(name.as_str().as_bytes()) else {
        return lost;
    };
    let sent = inputs::send(folder, name, &mut left, &mut to);
    // Either the end of the stream, or its loss. Both close it.
    let unsent = match sent {
        Ok(()) => {
            let _ = to.end();
            None
        }
        Err(unsent) => {
            drop(to);
            Some(unsent)
        }
    };

    let (stdout, stderr) = match receive(&helper) {
        Ok((Reply::Ready, handles)) if unsent.is_none() => {
            match <[OwnedFd; 2]>::try_from(handles) {
                Ok([out, err]) => (File::from(out), File::from(err)),
                Err(_) => return lost,
            }
        }
        // The launcher's own reason says more than "the input was refused". But if
        // the writer stopped, only the helper knows why.
        Ok((Reply::Refused(reason), _)) => {
            return match unsent {
                Some(unsent) if !matches!(unsent.why, Why::NotTaken(_)) => {
                    End::InputNotSent(unsent)
                }
                _ => End::Refused(reason),
            };
        }
        _ => return lost,
    };
    if going_ahead().is_err() || write_ask(&mut &helper, &Ask::Go).is_err() {
        // Closing the socket tells the helper to start nothing.
        return lost;
    }

    let reply = thread::scope(|scope| {
        scope.spawn(move || pass_on(stdout, output.stdout));
        scope.spawn(move || pass_on(stderr, output.stderr));
        receive(&helper)
    });
    match reply {
        Ok((Reply::Ended(ending), _)) => End::Ended(ending),
        Ok((Reply::Refused(reason), _)) => End::Refused(reason),
        _ => End::Lost { started: true },
    }
}

/// Copies the workload's bytes until it has closed its end.
fn pass_on(mut from: File, mut to: impl Write) {
    // Keep reading after a failed write, or the workload would wait for ever.
    if io::copy(&mut from, &mut to).is_err() {
        let _ = io::copy(&mut from, &mut io::sink());
    }
}

/// Reads one reply and the handles that came with it.
pub fn receive(helper: &UnixStream) -> io::Result<(Reply, Vec<OwnedFd>)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut message = Vec::new();
    let mut handles = Vec::new();
    loop {
        let wanted = match message.first_chunk::<4>() {
            None => 4,
            Some(length) => 4 + u32::from_be_bytes(*length) as usize,
        };
        // Every reply is a few bytes long.
        if wanted > 16 {
            return Err(invalid());
        }
        if message.len() >= 4 && message.len() == wanted {
            let reply = decode_reply_message(&message).map_err(|_| invalid())?;
            return Ok((reply, handles));
        }
        // Never more than this message, because the next one may bring handles.
        let mut bytes = [0u8; 16];
        let mut parts = [IoSliceMut::new(&mut bytes[..wanted - message.len()])];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut extra = RecvAncillaryBuffer::new(&mut space);
        let got = recvmsg(
            helper.as_fd(),
            &mut parts,
            &mut extra,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        for item in extra.drain() {
            if let RecvAncillaryMessage::ScmRights(files) = item {
                handles.extend(files);
            }
        }
        if got.bytes == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        // Handles that did not fit are lost, so the message is not whole.
        if got.flags.contains(ReturnFlags::CTRUNC) {
            return Err(invalid());
        }
        message.extend(&bytes[..got.bytes]);
    }
}
