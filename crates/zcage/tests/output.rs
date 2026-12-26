//! SEC-PLAT-002: the program itself says 0 only if what it has to say is
//! written. `--help` stands for every command here, as it is 0 and needs
//! nothing of the machine.
#![cfg(target_os = "linux")]

use std::fs::OpenOptions;
use std::process::{Command, Stdio};

fn code(out: Stdio) -> Option<i32> {
    let mut program = Command::new(env!("CARGO_BIN_EXE_zcage"));
    program.arg("--help").stdout(out).stderr(Stdio::null());
    program.status().unwrap().code()
}

#[test]
fn an_answer_that_is_not_written_is_never_the_code_0() {
    let open = |path: &str, write: bool| {
        let mut options = OpenOptions::new();
        Stdio::from(options.read(!write).write(write).open(path).unwrap())
    };
    assert_eq!(code(Stdio::piped()), Some(0));
    // A caller that wants only the code.
    assert_eq!(code(open("/dev/null", true)), Some(0));
    assert_eq!(code(open("/dev/full", true)), Some(1), "full");
    assert_eq!(code(open("/dev/null", false)), Some(1), "takes no writing");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    assert_eq!(code(writer.into()), Some(1), "closed");
}
