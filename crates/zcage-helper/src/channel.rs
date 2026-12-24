//! The helper's end of the socket to the launcher.

use rustix::net::{
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg, sockopt::socket_peercred,
};
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::time::Instant;
use zcage_protocol::message::{
    Ask, Reply, Unread, encode_reply, read_ask, read_greeting, write_greeting,
};
use zcage_protocol::time::{GREETING, MESSAGE, Until};

/// One launcher.
pub struct Channel(UnixStream);

impl Channel {
    pub fn new(stream: UnixStream) -> io::Result<Channel> {
        // For `reply`, which sends at once and not in parts.
        stream.set_write_timeout(Some(MESSAGE))?;
        Ok(Channel(stream))
    }

    /// The user that connected, as the kernel saw it.
    pub fn caller(&self) -> io::Result<u32> {
        Ok(socket_peercred(&self.0)?.uid.as_raw())
    }

    /// Before anything else: reads which version the launcher speaks, and says
    /// ours. A launcher with another version learns it from that.
    pub fn greet(&mut self) -> Result<(), Unread> {
        let mut stream = Until::new(&self.0, Instant::now() + GREETING);
        let theirs = read_greeting(&mut stream);
        if let Ok(()) | Err(Unread::Version(_)) = theirs {
            write_greeting(&mut stream).map_err(|_| Unread::Broken)?;
        }
        theirs
    }

    /// The launcher's next message, which has to be there whole in time.
    pub fn ask(&mut self) -> Result<Ask, Unread> {
        read_ask(&mut Until::new(&self.0, Instant::now() + MESSAGE))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use zcage_protocol::message::{VERSION, encode_ask};

    #[test]
    fn each_launcher_learns_the_version_and_only_the_same_one_goes_on() {
        let go = encode_ask(&Ask::Go).unwrap();
        for (theirs, wanted) in [
            (VERSION, Ok(())),
            (VERSION + 1, Err(Unread::Version(VERSION + 1))),
        ] {
            let (ours, mut launcher) = UnixStream::pair().unwrap();
            let mut channel = Channel::new(ours).unwrap();
            let greeting = [&b"zcage:"[..], &theirs.to_be_bytes()].concat();
            launcher
                .write_all(&[greeting, go.clone()].concat())
                .unwrap();
            assert_eq!(channel.greet(), wanted);
            let mut told = [0; 8];
            launcher.read_exact(&mut told).unwrap();
            assert_eq!(read_greeting(&mut &told[..]), Ok(()));
            // What came behind the greeting has not been touched.
            assert_eq!(channel.ask(), Ok(Ask::Go));
        }
    }

    #[test]
    fn whoever_does_not_greet_is_told_nothing() {
        let (ours, mut launcher) = UnixStream::pair().unwrap();
        let mut channel = Channel::new(ours).unwrap();
        launcher.write_all(b"GET / HTTP/1.1").unwrap();
        assert_eq!(channel.greet(), Err(Unread::Invalid));
        drop(channel);
        let mut told = Vec::new();
        let _ = launcher.read_to_end(&mut told);
        assert!(told.is_empty());
    }
}
