//! The list of system calls at work, with real tools (SEC-ISO-003). These launches
//! have another root image, which holds the tools of `tools/packages.txt`.

use crate::cases::All;
use crate::machine::{Asked, INSTALLED, LIMITS, Outcome, Ran, at, want};
use std::fs;
use std::path::PathBuf;
use zcage_helper::calls::{Cpu, of};
use zcage_launcher::helper::End;
use zcage_protocol::message::{Ending, Limits};
use zcage_sandbox_tests::calls::{Listed, every, named, settings};
use zcage_sandbox_tests::trace::Seen;

/// The other image, with the list of its digests.
const TOOLS: &str = "/opt/zcage-tools";
const KNOWN: &str = include_str!("../../zcage-helper/tests/gvisor-calls.txt");
/// Node needs more than the probe.
const ROOM: Limits = Limits {
    memory_bytes: 1 << 30,
    processes: 128,
    scratch_bytes: 64 << 20,
    wall_ms: 240_000,
    ..LIMITS
};

/// The list for this CPU, from the code that builds the filter.
fn listed() -> Outcome<Listed> {
    let cpu = Cpu::here().ok_or("no list for this CPU")?;
    let calls = of("explorer").ok_or("no list for the profile")?;
    let column = if cpu == Cpu::X86_64 { 1 } else { 2 };
    let here = KNOWN.lines().filter(|l| !l.starts_with('#')).filter(|l| {
        let number = l.split(' ').nth(column);
        number.is_some_and(|n| n != "-")
    });
    let owned = |all: Vec<&str>| all.into_iter().map(str::to_owned).collect();
    Ok(Listed {
        known: owned(here.filter_map(|l| l.split(' ').next()).collect()),
        allowed: owned(calls.allowed(cpu)),
        refused: owned(calls.refused.on(cpu).collect()),
        limited: calls
            .limited
            .iter()
            .map(|l| (l.call.to_owned(), l.otherwise))
            .collect(),
    })
}

fn ended_well(ran: &Ran) -> Outcome<()> {
    let ended = matches!(ran.end, End::Ended(Ending::Exited(0)));
    want(
        ended && ran.stderr.is_empty(),
        format!("{:?}, {:?}", ran.end, ran.stderr),
    )
}

/// The first line in which two texts differ.
fn same(seen: &str, wanted: &str) -> Outcome<()> {
    let (mut seen, mut wanted) = (seen.lines(), wanted.lines());
    let mut tool = "";
    loop {
        let (one, other) = (seen.next(), wanted.next());
        if let Some(name) = other.and_then(|l| l.strip_prefix("== ")) {
            tool = name;
        }
        want(one == other, format!("{tool}: {one:?} and not {other:?}"))?;
        if other.is_none() {
            return Ok(());
        }
    }
}

impl All {
    /// Puts the image with the tools in the place of the other one while `run` runs.
    pub fn with_tools<T>(&mut self, run: impl FnOnce(&mut All) -> Outcome<T>) -> Outcome<T> {
        let names = ["own", "own.sums"];
        for name in names {
            let (here, away) = (
                format!("{INSTALLED}/{name}"),
                format!("{TOOLS}/{name}-away"),
            );
            self.machine.root(["mv", "-T", &here, &away])?;
            self.machine
                .root(["mv", "-T", &format!("{TOOLS}/{name}"), &here])?;
        }
        let result = run(self);
        // Without this, every later case would run with the other image.
        for name in names {
            let (here, away) = (
                format!("{INSTALLED}/{name}"),
                format!("{TOOLS}/{name}-away"),
            );
            self.machine
                .root(["mv", "-T", &here, &format!("{TOOLS}/{name}")])?;
            self.machine.root(["mv", "-T", &away, &here])?;
        }
        result
    }

    pub fn tools(&mut self) -> Outcome<()> {
        self.with_tools(|all| {
            let calls = all.calls();
            let judged = |judge: &dyn Fn(&str) -> Outcome<String>| {
                calls.as_ref().map_err(Clone::clone).and_then(|o| judge(o))
            };
            let list = listed()?;
            for (name, seen) in [
                ("run.calls-settings", judged(&settings)),
                ("run.calls-named", judged(&named)),
                ("run.calls-every", judged(&|output| every(output, &list))),
            ] {
                all.case(name, seen);
            }
            let tools = all.each_tool();
            all.case("run.tools", tools);
            Ok(())
        })
    }

    /// A folder with one of the scripts, and with what it reads.
    fn script(&self, name: &str, files: &[(&str, &str)]) -> Outcome<PathBuf> {
        let folder = self.machine.base.join(name);
        at("a folder", fs::create_dir(&folder))?;
        for (file, content) in files {
            at("a file", fs::write(folder.join(file), content))?;
        }
        Ok(folder)
    }

    fn calls(&mut self) -> Outcome<String> {
        let script = include_str!("../tools/calls.py");
        let files = [("calls.py", script), ("known.txt", KNOWN)];
        let folder = self.script("calls", &files)?;
        let command = [
            "/usr/bin/python3",
            "/in/source/calls.py",
            "/in/source/known.txt",
        ];
        let mut asked = Asked::new(&folder, &command);
        asked.limits = ROOM;
        let ran = self.launch(&asked, || ())?;
        ended_well(&ran)?;
        Ok(ran.stdout)
    }

    fn each_tool(&mut self) -> Outcome<String> {
        let wanted = include_str!("../tools/tools-expected.txt");
        let files = [("tools.sh", include_str!("../tools/tools.sh"))];
        let folder = self.script("tools", &files)?;
        let command = ["/usr/bin/bash", "/in/source/tools.sh"];
        let mut asked = Asked::new(&folder, &command);
        asked.limits = ROOM;
        let ran = self.launch(&asked, || ())?;
        ended_well(&ran)?;
        same(&ran.stdout, wanted)?;
        let groups = wanted.lines().filter(|l| l.starts_with("== ")).count();
        Ok(format!(
            "{groups} groups of commands gave their normal results"
        ))
    }

    /// Python with its libraries reads the task's file.
    pub fn trace_tool(&mut self) -> Outcome<Seen> {
        self.with_tools(|all| {
            all.traced("tool", |all, folder, look| {
                let read = "print(open('/in/source/only-tool.txt').read())";
                let command = ["/usr/bin/python3", "-c", read];
                let mut asked = Asked::new(folder, &command);
                asked.limits = ROOM;
                let ran = all.launch(&asked, look)?;
                ended_well(&ran)?;
                want(ran.stdout == "tool\n", &ran.stdout)
            })
        })
    }
}
