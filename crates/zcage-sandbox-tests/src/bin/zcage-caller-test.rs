//! What another user of the machine can do (SEC-AUTH-002, SEC-CFG-002). The sandbox
//! tests start it as a test user. It needs no right that such a user does not have.
//!
//! - `zcage-caller-test connect SOCKET` connects, greets, and prints whether the other
//!   side greets as well.
//! - `zcage-caller-test ask SOCKET ID...` asks the collector for the result of each
//!   request ID, and prints what comes back, byte for byte.
//! - `zcage-caller-test own SOCKET list`, `... ended ID` or `... stop ID` asks the helper
//!   about the user's own launches, and prints the answer.
//! - `zcage-caller-test change FOLDER NAME...` tries to change each file NAME, to put
//!   another one in its place, to remove it, and to add one. It prints what happened.
//!
//! **It refuses to run anywhere but on a GitHub-hosted machine.**
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::Duration;
    use zcage_helper::guard::{IMAGE_DATA, only_on_a_disposable_machine};
    use zcage_launcher::helper::{ended, list, stop};
    use zcage_protocol::message::audit::encode_question;
    use zcage_protocol::message::write_greeting;
    use zcage_protocol::time::TO_ANSWER;

    /// Where the sandbox tests keep the owner's files. Everybody may write to it.
    const MEMORY: &str = "/dev/shm";

    pub fn main() -> ExitCode {
        let variable = |name: &str| std::env::var_os(name);
        if let Err(reason) = only_on_a_disposable_machine(variable, Path::new(IMAGE_DATA)) {
            eprintln!("refused: {}", reason.name());
            return ExitCode::from(2);
        }
        let words: Vec<String> = std::env::args().skip(1).collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        match &words[..] {
            ["connect", socket] => println!("{}", connect(Path::new(socket))),
            ["ask", socket, ids @ ..] => {
                for id in ids {
                    println!("{}", answered(Path::new(socket), id));
                }
            }
            ["own", socket, question @ ..] => println!("{}", own(Path::new(socket), question)),
            ["change", folder, names @ ..] => change(Path::new(folder), names),
            _ => return ExitCode::from(2),
        }
        ExitCode::SUCCESS
    }

    /// One word for what happened.
    fn said<T>(result: io::Result<T>) -> String {
        match result {
            Ok(_) => "done".to_owned(),
            Err(e) => format!("{:?}", e.kind()),
        }
    }

    fn connect(socket: &Path) -> String {
        match UnixStream::connect(socket) {
            Ok(stream) => match greeted(stream) {
                Ok(true) => "connected: greeted".to_owned(),
                Ok(false) => "connected: no word".to_owned(),
                Err(e) => format!("connected: {:?}", e.kind()),
            },
            Err(e) => format!("no connection: {:?}", e.kind()),
        }
    }

    /// Whether the other side answers our greeting with the same one before it closes.
    fn greeted(mut stream: UnixStream) -> io::Result<bool> {
        let mut ours = Vec::new();
        write_greeting(&mut ours)?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        // Whoever is refused may find it closed already.
        let _ = stream.write_all(&ours);
        let _ = stream.shutdown(Shutdown::Write);
        let mut answer = Vec::new();
        match stream.read_to_end(&mut answer) {
            // It closed with our greeting unread.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            other => drop(other?),
        }
        if answer.is_empty() || answer.starts_with(&ours) {
            return Ok(!answer.is_empty());
        }
        Err(io::ErrorKind::InvalidData.into())
    }

    /// What the collector sends back for the result of request `id`, in hex, or one word
    /// for what went wrong.
    fn answered(socket: &Path, id: &str) -> String {
        let id = u128::from_str_radix(id, 16).map_err(|_| io::ErrorKind::InvalidInput.into());
        match id.and_then(|id| reply(socket, id)) {
            Ok(bytes) => bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
            Err(e) => format!("{:?}", e.kind()),
        }
    }

    /// The one message that follows the collector's greeting, its length included.
    fn reply(socket: &Path, id: u128) -> io::Result<Vec<u8>> {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        let mut ours = Vec::new();
        write_greeting(&mut ours)?;
        stream.write_all(&ours)?;
        let mut theirs = vec![0; ours.len()];
        stream.read_exact(&mut theirs)?;
        if theirs != ours {
            return Err(io::ErrorKind::InvalidData.into());
        }
        stream.write_all(&encode_question(id))?;
        let mut message = vec![0; 4];
        stream.read_exact(&mut message)?;
        let length = message
            .iter()
            .fold(0, |n, &byte| n << 8 | usize::from(byte));
        if length > 64 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        message.resize(4 + length, 0);
        stream.read_exact(&mut message[4..])?;
        Ok(message)
    }

    /// What a launcher is told about the user's own launches.
    fn own(socket: &Path, question: &[&str]) -> String {
        let stream = match UnixStream::connect(socket) {
            Ok(stream) => stream,
            Err(e) => return format!("no connection: {:?}", e.kind()),
        };
        let id = |id: &str| u128::from_str_radix(id, 16).map_err(|e| format!("no ID: {e}"));
        let answer = match question {
            ["list"] => Ok(list(stream, TO_ANSWER)),
            ["ended", theirs] => id(theirs).map(|id| ended(stream, id, TO_ANSWER)),
            ["stop", theirs] => id(theirs).map(|id| stop(stream, id, TO_ANSWER)),
            _ => Err("no question".to_owned()),
        };
        match answer {
            Ok(answer) => format!("{answer:?}"),
            Err(why) => why,
        }
    }

    fn change(folder: &Path, names: &[&str]) {
        // On the same filesystem, or replacing would fail for another reason.
        let own = Path::new(MEMORY).join(format!("zcage-other-{}", std::process::id()));
        println!("own: {}", said(fs::write(&own, "x")));
        for name in names {
            let file = folder.join(name);
            println!(
                "write {name}: {}",
                said(OpenOptions::new().append(true).open(&file))
            );
            println!("replace {name}: {}", said(fs::rename(&own, &file)));
            println!("remove {name}: {}", said(fs::remove_file(&file)));
        }
        println!("add: {}", said(fs::write(folder.join("added"), "x")));
        println!("own: {}", said(fs::remove_file(&own)));
    }
}
