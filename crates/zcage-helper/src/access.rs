//! Each member by name in the access list of the helper's socket (SEC-AUTH-002).
//!
//! A session gets its groups at login. With only the group on the socket, a user who
//! was just added would have to log in again. The kernel looks at this list at each
//! connection instead, also for old sessions.
//!
//! **It only decides who gets as far as [`crate::caller::may_ask`],** which looks at the
//! members as they are then. So a list that is out of date lets nobody ask who may not.
//!
//! The list goes away with the socket, so the socket's unit sets it at each start. Until
//! then only the group counts.

use rustix::fs::{FileType, XattrFlags, lgetxattr, lsetxattr, lstat};
use std::io;
use std::path::Path;

const NAME: &str = "system.posix_acl_access";
/// `POSIX_ACL_XATTR_VERSION`.
const VERSION: u32 = 2;
/// Read and write. Both are needed for a connection.
const CONNECT: u16 = 6;
/// What the kernel puts where an entry has no user or group.
const NO_ID: u32 = u32::MAX;

/// The kinds of entries, in the order that the kernel asks for.
const OWNER: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP: u16 = 0x04;
const MASK: u16 = 0x10;
const OTHERS: u16 = 0x20;

/// Lets each of `users` connect to `socket`, beside its owner and its group, and
/// replaces the list that it had. Its mode stays 0660. It is an error if the kernel then
/// has another list.
pub fn set(socket: &Path, users: &[u32]) -> io::Result<()> {
    let is_socket = || Ok::<_, io::Error>(FileType::from_raw_mode(lstat(socket)?.st_mode));
    if is_socket()? != FileType::Socket {
        return Err(io::Error::other("it is no socket"));
    }
    let list = encode(users);
    lsetxattr(socket, NAME, &list, XattrFlags::empty())?;
    // One more, so that a longer one shows.
    let mut now = vec![0; list.len() + 1];
    let length = lgetxattr(socket, NAME, &mut now[..])?;
    if now[..length] != list {
        return Err(io::Error::other("the access list is another one"));
    }
    Ok(())
}

/// Lets `users` connect to both sockets, as [`set`] does. A socket that is not there now
/// gets its list when it is made, but one of them has to be there.
///
/// **The collector's never has more than the helper's.** So it has nobody by name while the
/// helper's changes, and also afterwards if that fails.
pub fn set_both(helper: &Path, collector: &Path, users: &[u32]) -> io::Result<()> {
    let there = |socket, users: &[u32]| match set(socket, users) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        done => done.map(|()| true),
    };
    let collectors = there(collector, &[])?;
    if !there(helper, users)? && !collectors {
        return Err(io::ErrorKind::NotFound.into());
    }
    if collectors {
        set(collector, users)?;
    }
    Ok(())
}

/// The list as the kernel takes it: a version, and then each entry's kind, rights and
/// number, the lowest byte first.
fn encode(users: &[u32]) -> Vec<u8> {
    let named = users.iter().map(|&user| (USER, CONNECT, user));
    let entries = [(OWNER, CONNECT, NO_ID)].into_iter().chain(named).chain([
        (GROUP, CONNECT, NO_ID),
        // The shown mode has this in the group's place.
        (MASK, CONNECT, NO_ID),
        (OTHERS, 0, NO_ID),
    ]);
    let mut list = VERSION.to_le_bytes().to_vec();
    for (kind, rights, number) in entries {
        list.extend(kind.to_le_bytes());
        list.extend(rights.to_le_bytes());
        list.extend(number.to_le_bytes());
    }
    list
}
