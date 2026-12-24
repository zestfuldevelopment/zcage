//! Random bytes from the kernel, for keys, nonces and IDs. There is no other
//! source, so without it nothing is made.

use std::io;

/// Without flags, this waits until the kernel's pool is ready. The collector
/// starts at boot, where `/dev/urandom` may answer before that, and a nonce
/// that can be guessed or repeated breaks the encryption.
#[cfg(target_os = "linux")]
pub(crate) fn fill(mut into: &mut [u8]) -> io::Result<()> {
    use rustix::rand::{GetRandomFlags, getrandom};
    while !into.is_empty() {
        match getrandom(&mut *into, GetRandomFlags::empty()) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(got) => into = &mut into[got..],
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// The collector runs on Linux only. Elsewhere this is for the tests.
#[cfg(not(target_os = "linux"))]
pub(crate) fn fill(into: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(into)
}
