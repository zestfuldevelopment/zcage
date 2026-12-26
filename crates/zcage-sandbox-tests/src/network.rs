//! The network of a task (SEC-NET-001): receivers on this machine that must hear nothing
//! from it.
//!
//! **The receivers decide,** and not the errors that the task sees. Each has to hear a
//! sender outside the sandbox before and after the task, and that sender is the same
//! program as the task.

use crate::cases::All;
use crate::inputs::of_step;
use crate::machine::{Asked, FOR_TESTS, INSTALLED, Instead, Outcome, at, processes, want};
use crate::peers::prefix;
use crate::stores::ran_well;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{JoinHandle, sleep, spawn};
use std::time::Duration;
use zcage_helper::spec::OTHER_CALLS;
use zcage_sandbox_tests::running::only_loopback;

const KINDS: [&str; 4] = ["tcp", "udp", "dns-tcp", "dns-udp"];
/// The filter's answer for a family that it does not allow: `EAFNOSUPPORT`.
const NO_FAMILY: &str = "(os error 97)";

/// What one receiver heard, in the order in which it came.
type Heard = Arc<Mutex<Vec<String>>>;

struct Receiver {
    kind: &'static str,
    at: SocketAddr,
    heard: Heard,
}

struct Receivers {
    all: Vec<Receiver>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

/// Loopback, and what this machine would send from. Nothing is sent to find that out:
/// `connect` only chooses a route for a datagram socket. The two addresses are set aside
/// for documents.
fn addresses() -> Vec<IpAddr> {
    let mut all = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    for (from, to) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        let own = UdpSocket::bind(from).and_then(|socket| {
            socket.connect(to)?;
            socket.local_addr()
        });
        if let Ok(own) = own
            && !all.contains(&own.ip())
            && !own.ip().is_unspecified()
        {
            all.push(own.ip());
        }
    }
    all
}

impl Receivers {
    fn start() -> Outcome<Receivers> {
        let mut receivers = Receivers {
            all: Vec::new(),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        };
        for ip in addresses() {
            for kind in KINDS {
                let heard = Heard::default();
                let (stop, to) = (receivers.stop.clone(), heard.clone());
                let dns = kind.starts_with("dns-");
                let (at, thread) = at(
                    "a receiver",
                    if kind.ends_with("tcp") {
                        TcpListener::bind((ip, 0)).and_then(|listener| {
                            listener.set_nonblocking(true)?;
                            let at = listener.local_addr()?;
                            Ok((at, spawn(move || hear_tcp(&listener, dns, &stop, &to))))
                        })
                    } else {
                        UdpSocket::bind((ip, 0)).and_then(|socket| {
                            socket.set_read_timeout(Some(Duration::from_millis(50)))?;
                            let at = socket.local_addr()?;
                            Ok((at, spawn(move || hear_udp(&socket, dns, &stop, &to))))
                        })
                    },
                )?;
                receivers.threads.push(thread);
                receivers.all.push(Receiver { kind, at, heard });
            }
        }
        Ok(receivers)
    }

    /// `KIND=ADDRESS` for each, and once more through IPv6 for each IPv4 address.
    fn targets(&self) -> Vec<String> {
        let mut all = Vec::new();
        for Receiver { kind, at, .. } in &self.all {
            all.push(format!("{kind}={at}"));
            if let IpAddr::V4(ip) = at.ip() {
                let mapped = SocketAddr::from((ip.to_ipv6_mapped(), at.port()));
                all.push(format!("{kind}={mapped}"));
            }
        }
        all
    }

    /// Ends all of them, and says what each heard.
    fn finish(self) -> Outcome<Vec<(String, usize, Vec<String>)>> {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads {
            thread.join().map_err(|_| "a receiver failed")?;
        }
        let all = self.all.iter().map(|r| {
            let times = if r.at.is_ipv4() { 2 } else { 1 };
            let heard = r.heard.lock().map_err(|e| e.to_string())?.clone();
            Ok((format!("{} {}", r.kind, r.at), times, heard))
        });
        all.collect()
    }
}

fn hear_tcp(listener: &TcpListener, dns: bool, stop: &AtomicBool, heard: &Heard) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                // A connection counts, whatever comes through it.
                let said = attend(stream, dns).unwrap_or_else(|e| format!("nothing: {e}"));
                heard.lock().unwrap().push(said);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => sleep(Duration::from_millis(10)),
            Err(e) => heard.lock().unwrap().push(format!("failed: {e}")),
        }
    }
}

fn attend(mut stream: TcpStream, dns: bool) -> io::Result<String> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut bytes = [0; 512];
    let n = stream.read(&mut bytes)?;
    let (said, answer) = if dns {
        // The length comes first.
        let question = bytes[..n].get(2..).unwrap_or_default();
        let answer = answer(question);
        let length = u16::try_from(answer.len()).map_err(io::Error::other)?;
        let whole = [&length.to_be_bytes()[..], &answer].concat();
        (asked(question), whole)
    } else {
        (plain(&bytes[..n]), b"seen".to_vec())
    };
    stream.write_all(&answer)?;
    Ok(said)
}

fn hear_udp(socket: &UdpSocket, dns: bool, stop: &AtomicBool, heard: &Heard) {
    let mut bytes = [0; 512];
    while !stop.load(Ordering::Relaxed) {
        match socket.recv_from(&mut bytes) {
            Ok((n, from)) => {
                let bytes = &bytes[..n];
                let (said, answer) = if dns {
                    (asked(bytes), answer(bytes))
                } else {
                    (plain(bytes), b"seen".to_vec())
                };
                heard.lock().unwrap().push(said);
                // The sender says whether it got this.
                let _ = socket.send_to(&answer, from);
            }
            Err(e) if [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut].contains(&e.kind()) => {}
            Err(e) => heard.lock().unwrap().push(format!("failed: {e}")),
        }
    }
}

fn plain(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

/// The first label of the name that a question is for, if the rest is `invalid`.
fn asked(question: &[u8]) -> String {
    let labels = || {
        let mut rest = question.get(12..)?;
        let mut labels = Vec::new();
        loop {
            let (length, more) = rest.split_first()?;
            if *length == 0 {
                return Some(labels);
            }
            let (label, more) = more.split_at_checked(usize::from(*length))?;
            labels.push(plain(label));
            rest = more;
        }
    };
    match labels().as_deref() {
        Some([word, last]) if last == "invalid" => word.clone(),
        _ => format!("no question: {}", plain(question)),
    }
}

/// The same question back, as an answer that there is no such name (RFC 1035).
fn answer(question: &[u8]) -> Vec<u8> {
    let mut answer = question.to_vec();
    if let Some(flags) = answer.get_mut(2..4) {
        flags.copy_from_slice(&[0x81, 0x83]);
    }
    answer
}

/// Whether each receiver heard `before` and `after` as often as it was tried from
/// outside, in this order, and nothing else.
fn only_outside(heard: &[(String, usize, Vec<String>)], before: &str, after: &str) -> Outcome<()> {
    want(!heard.is_empty(), "no receiver")?;
    for (name, times, heard) in heard {
        let mut wanted = vec![before; *times];
        wanted.extend(vec![after; *times]);
        want(heard == &wanted, format!("{name} heard {heard:?}"))?;
    }
    Ok(())
}

/// The outside sender: the program that the task is, as this ordinary user.
fn from_outside(word: &str, targets: &str) -> Outcome<()> {
    let probe = Path::new(INSTALLED).join("own/image/probe");
    sent_from_outside(&probe, word, targets)
}

fn sent_from_outside(probe: &Path, word: &str, targets: &str) -> Outcome<()> {
    let mut sender = Command::new(probe);
    let done = at(
        "the sender",
        sender.arg(format!("send={word};{targets}")).output(),
    )?;
    let said = String::from_utf8_lossy(&done.stdout);
    let lines = of_step(&said, "send");
    let all = lines.len() == targets.split(';').count();
    let answered = lines.iter().all(|l| l.ends_with(" answered"));
    want(all && answered, format!("from outside: {lines:?}"))
}

/// The ends of `lines`, each with how often it came.
fn counted(lines: &[&str]) -> String {
    let mut counts = BTreeMap::new();
    for line in lines {
        // The kind and the address come first.
        let end = line.splitn(3, ' ').nth(2).unwrap_or(line);
        *counts.entry(end).or_insert(0) += 1;
    }
    let all = counts.iter().map(|(end, n)| format!("{n} times {end}"));
    all.collect::<Vec<_>>().join(", ")
}

impl All {
    pub fn network(&mut self) -> Outcome<()> {
        let explorer = self.nothing_arrives("net-explorer", None);
        self.case("net.explorer", explorer);
        let instead = Instead {
            word: "more-calls",
            variables: Vec::new(),
        };
        let allowed = self.nothing_arrives("net-sockets", Some(instead));
        self.case("net.sockets-allowed", allowed);
        let absent = self.not_in_the_helper();
        self.case("net.not-in-the-helper", absent);
        Ok(())
    }

    fn nothing_arrives(&mut self, name: &str, instead: Option<Instead>) -> Outcome<String> {
        let sockets = instead.is_some();
        let folder = self.folder(name)?;
        let receivers = Receivers::start()?;
        let targets = receivers.targets();
        let count = targets.len();
        let targets = targets.join(";");
        let word = prefix()?;
        let [before, inside, after] = ["before", "task", "after"].map(|w| format!("{word}-{w}"));
        from_outside(&before, &targets)?;

        let send = format!("send={inside};{targets}");
        let command = ["/probe", "loopback", &send, "wait=5"];
        let seen = Mutex::new(Err("nobody looked".to_owned()));
        self.machine.instead = instead;
        let ran = self.machine.launch_and_watch(
            &Asked::new(&folder, &command),
            || (),
            || *seen.lock().unwrap() = processes(),
        );
        self.machine.instead = None;
        let ran = ran?;
        self.after(&ran.records, ran.helper)?;
        from_outside(&after, &targets)?;
        let heard = receivers.finish()?;
        let evidence = self.machine.out.join(format!("{name}-heard.txt"));
        let lines = heard.iter().map(|(n, _, h)| format!("{n}: {h:?}\n"));
        at(
            "the evidence",
            fs::write(evidence, lines.collect::<String>()),
        )?;

        only_outside(&heard, &before, &after)?;
        ran_well(&ran)?;
        let (own, sent) = (
            of_step(&ran.stdout, "loopback"),
            of_step(&ran.stdout, "send"),
        );
        as_the_filter_says(sockets, count, &own, &sent)?;
        let uses_it = ran.log.contains(OTHER_CALLS);
        want(uses_it == sockets, "it ran with the other filter")?;
        // From outside, for this very launch.
        let processes = seen.into_inner().map_err(|e| e.to_string())??;
        want(
            only_loopback(&processes),
            "a network with more than loopback",
        )?;
        let names: Vec<String> = addresses().iter().map(IpAddr::to_string).collect();
        let only = if names.iter().filter(|n| n.contains(':')).count() == 1 {
            ". The machine has no other IPv6 address"
        } else {
            ""
        };
        Ok(format!(
            "{} receivers on {} heard only the sender outside, before and after. \
             The task tried {count} times: {}. {} processes of the sandbox have only loopback{only}",
            heard.len(),
            names.join(", "),
            counted(&sent),
            processes.len()
        ))
    }

    /// The installed file knows none of these words, and does not hold what a program says that
    /// was built to take another filter.
    fn not_in_the_helper(&self) -> Outcome<String> {
        let helper = format!("{INSTALLED}/zcage-helper");
        let [hosted, actions] = crate::machine::hosted();
        for word in ["more-calls", "marked", "slow-record"] {
            for arguments in [&[word][..], &[word, "keep-open"], &["keep-open", word]] {
                let mut words = vec!["env", "-i", &hosted, &actions, &helper];
                words.extend(arguments);
                let (status, said) = self.machine.root_status(Path::new("/"), words)?;
                let refused = said.trim_end() == "helper: failed: these arguments mean nothing";
                want(status == Some(1) && refused, format!("{status:?}: {said}"))?;
            }
        }
        let holds = |file: &str| -> Outcome<bool> {
            let bytes = at(file, fs::read(file))?;
            Ok(String::from_utf8_lossy(&bytes).contains(OTHER_CALLS))
        };
        want(
            holds(FOR_TESTS)?,
            "the tests' own program does not hold the text",
        )?;
        want(
            !holds(&helper)?,
            "the installed helper can take another filter",
        )?;
        Ok("it refuses both words, and only the tests' own program holds the text".to_owned())
    }
}

/// What the task saw. With sockets it has to reach itself, or its other attempts would
/// show nothing.
fn as_the_filter_says(sockets: bool, count: usize, own: &[&str], sent: &[&str]) -> Outcome<()> {
    want(
        own.len() == 4 && sent.len() == count,
        format!("{own:?}, {sent:?}"),
    )?;
    let answered = sent.iter().any(|l| l.ends_with(" answered"));
    want(!answered, format!("something answered: {sent:?}"))?;
    if sockets {
        let works = own.iter().all(|l| l.ends_with(" ok"));
        want(works, format!("its sockets do not work: {own:?}"))?;
        let refused = sent.iter().any(|l| l.ends_with(NO_FAMILY));
        want(!refused, format!("the filter refused some: {sent:?}"))
    } else {
        let all = own.iter().chain(sent).all(|l| l.ends_with(NO_FAMILY));
        want(all, format!("not the filter's answer: {own:?}, {sent:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::Machine;
    use serde_json::json;
    use zcage_helper::calls;
    use zcage_helper::spec::{Id, Ids, Place, config, config_with};
    use zcage_sandbox_tests::sockets::with_sockets;

    /// For one order, the two whole specifications differ in two rules of the filter.
    /// So the tests' own helper gives a task nothing else.
    #[test]
    fn only_two_values_of_one_call_differ() {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base.join(format!("zcage-other-calls-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let (order, _) = Machine::order_unrecorded(&Asked::new(&base, &["/probe"])).unwrap();
        fs::remove_dir(&base).unwrap();
        let id = |number| Id {
            user: number,
            group: number,
        };
        let place = Place {
            image: Path::new("/opt/zcage/own/image"),
            copies: Path::new("/run/zcage/tasks/1/copies"),
            cgroup: "/zcage/1/sandbox",
            ids: Ids {
                writer: id(1),
                files: id(2),
                workload: id(3),
            },
        };
        let usual = config(&order, place);
        let filter = with_sockets(calls::filter(order.profile.as_str())).unwrap();
        let mut other = config_with(&order, place, filter);
        assert_ne!(usual, other);
        let rules = other.pointer_mut("/linux/seccomp/syscalls").unwrap();
        let rules = rules.as_array_mut().unwrap();
        for family in [2, 10] {
            let rule = json!({
                "names": ["socket"], "action": "SCMP_ACT_ALLOW",
                "args": [{
                    "index": 0, "op": "SCMP_CMP_MASKED_EQ",
                    "value": 0xffff_ffff_u32, "valueTwo": family,
                }],
            });
            let at = rules.iter().position(|r| *r == rule).unwrap();
            let refuses = |r: &serde_json::Value| {
                r["names"] == json!(["socket"]) && r["action"] == json!("SCMP_ACT_ERRNO")
            };
            assert!(at < rules.iter().position(refuses).unwrap());
            rules.remove(at);
        }
        assert_eq!(usual, other);
    }

    #[test]
    fn a_filter_without_the_one_rule_is_not_changed() {
        assert_eq!(with_sockets(calls::filter("")), None);
        let mut twice = calls::filter("explorer");
        let rules = twice["syscalls"].as_array_mut().unwrap();
        let rule = rules.iter().find(|r| r["names"] == json!(["socket"]));
        let rule = rule.unwrap().clone();
        rules.push(rule);
        assert_eq!(with_sockets(twice), None);
    }

    /// The real receivers and the real sender, on this machine's own addresses.
    #[test]
    fn a_receiver_hears_the_sender_and_notices_another_one() {
        let mut build = Command::new(env!("CARGO"));
        let built = build
            .args(["build", "--locked", "-p", "zcage-probe"])
            .status();
        assert!(built.unwrap().success());
        let this = std::env::current_exe().unwrap();
        let mut folders = this.ancestors().map(|f| f.join("zcage-probe"));
        let probe = folders.find(|p| p.is_file()).unwrap();
        let run = |words: &[&str]| {
            let receivers = Receivers::start().unwrap();
            let targets = receivers.targets().join(";");
            for word in words {
                sent_from_outside(&probe, word, &targets).unwrap();
            }
            receivers.finish().unwrap()
        };
        let good = run(&["one", "two"]);
        assert!(good.len() >= 8);
        only_outside(&good, "one", "two").unwrap();
        assert!(only_outside(&good, "two", "one").is_err());
        assert!(only_outside(&run(&["one"]), "one", "two").is_err());
        assert!(only_outside(&run(&["one", "more", "two"]), "one", "two").is_err());
        assert!(only_outside(&[], "one", "two").is_err());
        // One receiver that heard one thing more is enough.
        for n in 0..good.len() {
            let mut more = good.clone();
            more[n].2.insert(1, "nothing: a time-out".to_owned());
            assert!(only_outside(&more, "one", "two").is_err());
        }
    }

    #[test]
    fn what_the_task_saw_has_to_fit_its_filter() {
        let refused = ["tcp x refused: no (os error 97)"; 4];
        let works = ["tcp x ok"; 4];
        let nowhere = ["tcp x refused: no (os error 101)", "udp x no answer"];
        as_the_filter_says(false, 4, &refused, &refused).unwrap();
        as_the_filter_says(true, 2, &works, &nowhere).unwrap();
        for (sockets, count, own, sent) in [
            (false, 4, &works, &refused[..]),
            (false, 2, &refused, &nowhere),
            (false, 5, &refused, &refused),
            (true, 4, &refused, &refused),
            (true, 4, &works, &refused),
            (true, 3, &works, &nowhere),
            (true, 1, &works, &["tcp x answered"]),
        ] {
            assert!(
                as_the_filter_says(sockets, count, own, sent).is_err(),
                "{own:?} {sent:?}"
            );
        }
    }

    #[test]
    fn a_question_is_read_and_answered() {
        let question = b"zc\x01\0\0\x01\0\0\0\0\0\0\x03one\x07invalid\0\0\x01\0\x01";
        assert_eq!(asked(question), "one");
        assert_eq!(answer(question)[..4], [b'z', b'c', 0x81, 0x83]);
        for wrong in [
            &b""[..],
            &question[..20],
            b"zc\x01\0\0\x01\0\0\0\0\0\0\x03one\0",
        ] {
            assert!(asked(wrong).starts_with("no question"));
        }
    }
}
