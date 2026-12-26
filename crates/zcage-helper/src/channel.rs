//! The helper's end of the socket to the launcher.

use crate::caller::{self, Caller};
use crate::ender::Watched;
use crate::stops::Mark;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::time::Instant;
use zcage_protocol::message::own::{Answer, Opening, encode_answer, read_opening};
use zcage_protocol::message::{
    Ask, Reply, Unread, encode_reply, read_ask, read_greeting, write_greeting,
};
use zcage_protocol::time::{GREETING, MESSAGE, Until};

/// One launcher.
pub struct Channel {
    stream: UnixStream,
    /// Where a stop of this launch would be.
    mark: Option<Mark>,
}

impl Channel {
    pub fn new(stream: UnixStream) -> io::Result<Channel> {
        // For `reply`, which sends at once and not in parts.
        stream.set_write_timeout(Some(MESSAGE))?;
        Ok(Channel { stream, mark: None })
    }

    /// From now on the looks at this launcher see a stop of its launch as well.
    pub fn watch(&mut self, mark: Mark) {
        self.mark = Some(mark);
    }

    pub fn mark(&self) -> Option<&Mark> {
        self.mark.as_ref()
    }

    /// What the second thread looks at, once there is a mark to look for.
    pub fn watched(&self) -> io::Result<Option<Watched>> {
        let Some(mark) = &self.mark else {
            return Ok(None);
        };
        Ok(Some(Watched {
            launcher: self.stream.try_clone()?.into(),
            mark: mark.try_clone()?,
        }))
    }

    /// Whether the user has stopped the launch. **An error is no "no".**
    pub fn is_stopped(&self) -> Result<bool, Errno> {
        self.mark.as_ref().map_or(Ok(false), Mark::there)
    }

    /// Whether to stop waiting for the task: its user has stopped it, or its launcher is
    /// gone. A mark that cannot be looked at is no stop here, and is looked at again. The
    /// time limit holds whatever it says.
    pub fn is_unwanted(&self) -> io::Result<bool> {
        Ok(matches!(self.is_stopped(), Ok(true)) || self.is_gone()?)
    }

    /// Who connected, as the kernel saw it.
    pub fn caller(&self) -> io::Result<Caller> {
        caller::of(&self.stream)
    }

    /// Before anything else: reads which version the launcher speaks, and says
    /// ours. A launcher with another version learns it from that.
    pub fn greet(&mut self) -> Result<(), Unread> {
        let mut stream = Until::new(&self.stream, Instant::now() + GREETING);
        let theirs = read_greeting(&mut stream);
        if let Ok(()) | Err(Unread::Version(_)) = theirs {
            write_greeting(&mut stream).map_err(|_| Unread::Broken)?;
        }
        theirs
    }

    /// The first message after the greeting, which has to be there whole in time.
    pub fn opening(&mut self) -> Result<Opening, Unread> {
        read_opening(&mut Until::new(&self.stream, Instant::now() + MESSAGE))
    }

    /// The launcher's next message, which has to be there whole in time.
    pub fn ask(&mut self) -> Result<Ask, Unread> {
        read_ask(&mut Until::new(&self.stream, Instant::now() + MESSAGE))
    }

    /// Whether nobody holds the launcher's end any more. **One that is silent, or has only
    /// said that it sends nothing more, is not gone.** This waits for nothing and reads
    /// nothing, so what is still there hides nothing and stays there.
    pub fn is_gone(&self) -> io::Result<bool> {
        let mut looked = [PollFd::new(&self.stream, PollFlags::empty())];
        // The kernel says these two unasked. The second means that it went without having
        // read everything.
        let gone = PollFlags::HUP | PollFlags::ERR;
        match poll(&mut looked, Some(&Timespec::default())) {
            Ok(_) => Ok(looked[0].revents().intersects(gone)),
            Err(Errno::INTR) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The answer to a question about launches.
    pub fn answer(&self, answer: &Answer) -> io::Result<()> {
        self.send(&encode_answer(answer)?, &[])
    }

    /// Sends `reply` and a copy of each of `handles` in one message.
    pub fn reply(&self, reply: Reply, handles: &[BorrowedFd]) -> io::Result<()> {
        self.send(&encode_reply(reply), handles)
    }

    fn send(&self, message: &[u8], handles: &[BorrowedFd]) -> io::Result<()> {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut extra = SendAncillaryBuffer::new(&mut space);
        if !handles.is_empty() && !extra.push(SendAncillaryMessage::ScmRights(handles)) {
            return Err(io::Error::other("too many handles"));
        }
        let parts = [IoSlice::new(message)];
        // The launcher may be gone. That must be an error and not a signal.
        let sent = sendmsg(self.stream.as_fd(), &parts, &mut extra, SendFlags::NOSIGNAL)?;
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
    fn only_a_launcher_that_closed_its_end_is_gone() {
        let pair = || {
            let (ours, launcher) = UnixStream::pair().unwrap();
            (Channel::new(ours).unwrap(), launcher)
        };
        // Silent, and then with something that nobody asked for.
        let (mut channel, mut launcher) = pair();
        assert!(!channel.is_gone().unwrap());
        launcher.write_all(&encode_ask(&Ask::Go).unwrap()).unwrap();
        assert!(!channel.is_gone().unwrap());
        // Another holder of the same end keeps it open.
        let other = launcher.try_clone().unwrap();
        drop(launcher);
        assert!(!channel.is_gone().unwrap());
        drop(other);
        assert!(channel.is_gone().unwrap());
        // What was sent before is still there.
        assert_eq!(channel.ask(), Ok(Ask::Go));
        assert!(channel.is_gone().unwrap());

        // It says nothing more, but still hears.
        let (channel, launcher) = pair();
        launcher.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(!channel.is_gone().unwrap());
        drop(launcher);
        assert!(channel.is_gone().unwrap());
        // It went without having read what it was told.
        let (channel, launcher) = pair();
        channel.reply(Reply::Ready, &[]).unwrap();
        drop(launcher);
        assert!(channel.is_gone().unwrap());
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
