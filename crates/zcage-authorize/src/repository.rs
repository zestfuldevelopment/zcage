//! The file `.zcage.json` at the top of an input (SEC-POL-004, SEC-CFG-001).
//!
//! **Its writer is not trusted.** It can lower a limit or leave out an input, and
//! nothing else. It is read only after the input's grant was committed.

use crate::formats::{self, Repository};
use crate::place::{HERE, same, seen};
use crate::unusable::Fault;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, openat2};
use std::fs::File;
use std::io::Read;
use std::os::fd::BorrowedFd;

const NAME: &str = ".zcage.json";
const MOST_BYTES: u64 = 16 * 1024;

/// The file of the input that is open here, if it has one. `meanwhile` is called once
/// it is open and checked, for tests.
pub(crate) fn read(
    input: BorrowedFd,
    chosen: &str,
    meanwhile: impl FnOnce(),
) -> Result<Option<Repository>, Fault> {
    // A pipe opens at once this way, and is then refused.
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let stay = HERE | ResolveFlags::NO_XDEV;
    let file = match openat2(input, NAME, flags, Mode::empty(), stay).map_err(seen) {
        Err(Fault::Missing) => return Ok(None),
        file => File::from(file?),
    };
    let before = fstat(&file).map_err(seen)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
        return Err(Fault::NotAFile);
    }
    meanwhile();
    let mut bytes = Vec::new();
    let read = (&file).take(MOST_BYTES + 1).read_to_end(&mut bytes);
    read.map_err(|e| Fault::Unreadable(e.kind()))?;
    if bytes.len() as u64 > MOST_BYTES {
        return Err(Fault::TooLarge);
    }
    if !same(&before, &fstat(&file).map_err(seen)?) {
        return Err(Fault::Changed);
    }
    formats::repository(&bytes, chosen).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::fd::AsFd;

    #[test]
    fn a_file_that_changes_while_it_is_read_is_refused() {
        let base = format!("zcage-repository-{}", std::process::id());
        let base = std::env::temp_dir().join(base);
        fs::create_dir(&base).unwrap();
        let path = base.join(NAME);
        let text = r#"{"format":"zcage.repository/v1alpha1","leave_out":["a"]}"#;
        fs::write(&path, text).unwrap();
        let folder = File::open(&base).unwrap();
        let read = |meanwhile: &dyn Fn()| read(folder.as_fd(), "explorer", meanwhile);
        let whole = read(&|| ()).ok().flatten().unwrap();
        assert_eq!(whole.leave_out, ["a"]);
        let changed = read(&|| fs::write(&path, text.replace("a\"]", "a\" ]")).unwrap());
        assert_eq!(changed.err(), Some(Fault::Changed));
        // Another file under the name is not the one that is read.
        let swapped = read(&|| {
            fs::write(base.join("new"), "{}").unwrap();
            fs::rename(base.join("new"), &path).unwrap();
        });
        assert_eq!(swapped.err(), Some(Fault::Changed));
        fs::remove_dir_all(base).unwrap();
    }
}
