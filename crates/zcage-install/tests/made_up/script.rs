//! A shell script that takes the place of a program. **Only a test has one.**

use std::fs;
use std::io;
use std::path::Path;
use std::process::{Child, Command};

/// Makes a program of `text` at `at`. `start` starts the child that does it.
///
/// **This process never has the program open for writing.** Tests run in threads beside each
/// other, and a child that one of them starts has the open files of this process until its
/// own program begins. While such a child can write to a program, that program can't be
/// started: "Text file busy". So the text goes into a plain file, and `install` makes the
/// program from it.
pub fn script(at: &Path, text: &str, start: fn(&mut Command) -> io::Result<Child>) {
    let mut plain = at.as_os_str().to_owned();
    plain.push(".text");
    fs::write(&plain, format!("#!/bin/sh\n{text}\n")).unwrap();
    let mut install = Command::new("/usr/bin/install");
    install.args(["-m", "0755"]).arg(&plain).arg(at);
    let done = start(&mut install).unwrap().wait().unwrap();
    assert!(done.success(), "{at:?}: {done}");
    fs::remove_file(plain).unwrap();
}
