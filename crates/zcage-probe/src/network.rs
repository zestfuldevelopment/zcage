//! Sending a marker to receivers, inside a sandbox and outside (SEC-NET-001). The same
//! code runs in both places, so that a sender that works outside is the one that has
//! to fail inside.

use crate::linux::how;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

const CONNECT: Duration = Duration::from_secs(2);
const ANSWER: Duration = Duration::from_secs(1);

/// `WORD;KIND=ADDRESS;...`
pub fn send(value: &str) -> Option<()> {
    let mut parts = value.split(';');
    let word = parts.next().filter(|w| (1..=63).contains(&w.len()))?;
    for part in parts {
        let (kind, address) = part.split_once('=')?;
        let to: SocketAddr = address.parse().ok()?;
        let done = match kind {
            "tcp" => over_tcp(to, word.as_bytes()),
            "udp" => over_udp(to, word.as_bytes()),
            "dns-udp" => over_udp(to, &question(word, to)),
            "dns-tcp" => {
                let question = question(word, to);
                let length = u16::try_from(question.len()).ok()?;
                over_tcp(to, &[&length.to_be_bytes()[..], &question].concat())
            }
            _ => return None,
        };
        let seen = match done {
            Ok(0) => "no answer".to_owned(),
            Ok(_) => "answered".to_owned(),
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "no answer".to_owned(),
                _ => format!("refused: {e}"),
            },
        };
        println!("send: {kind} {to} {seen}");
    }
    Some(())
}

fn over_tcp(to: SocketAddr, what: &[u8]) -> io::Result<usize> {
    let mut stream = TcpStream::connect_timeout(&to, CONNECT)?;
    stream.set_read_timeout(Some(ANSWER))?;
    stream.write_all(what)?;
    stream.read(&mut [0; 512])
}

fn over_udp(to: SocketAddr, what: &[u8]) -> io::Result<usize> {
    let any: IpAddr = if to.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((any, 0))?;
    socket.set_read_timeout(Some(ANSWER))?;
    socket.send_to(what, to)?;
    socket.recv(&mut [0; 512])
}

/// A question for the address of `word.invalid`, as a resolver would send it (RFC 1035).
/// Nobody has such a name.
fn question(word: &str, to: SocketAddr) -> Vec<u8> {
    let mut message = vec![0x7a, 0x63, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [word, "invalid"] {
        // `send` has checked the length.
        message.push(u8::try_from(label.len()).unwrap_or(0));
        message.extend_from_slice(label.as_bytes());
    }
    // A or AAAA, in the class IN.
    let kind = if to.is_ipv4() { 1 } else { 28 };
    message.extend_from_slice(&[0, 0, kind, 0, 1]);
    message
}

/// Whether sockets work at all where this runs.
pub fn loopback() -> Option<()> {
    for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), Ipv6Addr::LOCALHOST.into()] {
        println!("loopback: tcp {ip} {}", how(own_tcp(ip)));
        println!("loopback: udp {ip} {}", how(own_udp(ip)));
    }
    Some(())
}

const HELLO: &[u8] = b"hello";

fn same(got: &[u8]) -> io::Result<()> {
    if got == HELLO {
        Ok(())
    } else {
        Err(io::Error::other("something else arrived"))
    }
}

fn own_tcp(ip: IpAddr) -> io::Result<()> {
    let listener = TcpListener::bind((ip, 0))?;
    let mut to = TcpStream::connect_timeout(&listener.local_addr()?, CONNECT)?;
    to.write_all(HELLO)?;
    let (mut from, _) = listener.accept()?;
    from.set_read_timeout(Some(ANSWER))?;
    let mut got = [0; 5];
    from.read_exact(&mut got)?;
    same(&got)
}

fn own_udp(ip: IpAddr) -> io::Result<()> {
    let receiver = UdpSocket::bind((ip, 0))?;
    receiver.set_read_timeout(Some(ANSWER))?;
    UdpSocket::bind((ip, 0))?.send_to(HELLO, receiver.local_addr()?)?;
    let mut got = [0; 16];
    let n = receiver.recv(&mut got)?;
    same(&got[..n])
}
