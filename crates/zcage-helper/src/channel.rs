//! The helper's end of the socket to the launcher.

use rustix::net::{
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg, sockopt::socket_peercred,
};
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use zcage_protocol::message::{Ask, Reply, Unread, encode_reply, read_ask};

/// How long the launcher may take for its next message.
const PATIENCE: Duration = Duration::from_secs(10);

/// One launcher.
pub struct Channel(UnixStream);

impl Channel {
    pub fn new(stream: UnixStream) -> io::Result<Channel> {
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        Ok(Channel(stream))
    }

    /// The user that connected, as the kernel saw it.
    pub fn caller(&self) -> io::Result<u32> {
        Ok(socket_peercred(&self.0)?.uid.as_raw())
    }

    pub fn ask(&mut self) -> Result<Ask, Unread> {
        read_ask(&mut self.0)
    }

    /// Sends `reply` and a copy of each of `handles` in one message.
    pub fn reply(&self, reply: Reply, handles: &[BorrowedFd]) -> io::Result<()> {
        let message = encode_reply(reply);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut extra = SendAncillaryBuffer::new(&mut space);
        if !handles.is_empty() && !extra.push(SendAncillaryMessage::ScmRights(handles)) {
            return Err(io::Error::other("too many handles"));
        }
        let parts = [IoSlice::new(&message)];
        // The launcher may be gone. That must be an error and not a signal.
        let sent = sendmsg(self.0.as_fd(), &parts, &mut extra, SendFlags::NOSIGNAL)?;
        if sent == message.len() {
            Ok(())
        } else {
            Err(io::ErrorKind::WriteZero.into())
        }
    }
}
