//! SEC-PLAT-007, SEC-AUTH-002: the first message of a connection, as the helper takes
//! it. The caller is who the kernel says, which here is the test's own user. Nothing
//! runs as root, and no launch runs.
#![cfg(all(target_os = "linux", feature = "test-only"))]

mod common;

use common::order;
use std::cell::Cell;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use zcage_helper::asked::first;
use zcage_helper::channel::Channel;
use zcage_helper::launch_file::Folder;
use zcage_helper::launch_state::{Opened, UnitGroup};
use zcage_helper::stops::Stops;
use zcage_protocol::message::own::{
    Answer, Question, Stage, read_answer, write_check, write_question,
};
use zcage_protocol::message::{
    Ask, Label, Launch, Left, REPLY_MAX, Reason, Reply, VERSION, decode_reply_message, write_ask,
    write_greeting,
};

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let at = std::env::temp_dir().join(format!("zcage-asked-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&at);
        fs::create_dir_all(at.join("launches")).unwrap();
        fs::create_dir(at.join("stop")).unwrap();
        World(at)
    }

    fn folders(&self) -> io::Result<(Folder, Stops)> {
        let launches = Folder::open(&self.0.join("launches"))?;
        Ok((launches, Stops::open(&self.0.join("stop"))?))
    }

    /// A launch of `user` that has not started. Its helper is gone.
    fn launch(&self, user: u32, request_id: u128) {
        let (launches, _) = self.folders().unwrap();
        let opened = Opened {
            user,
            request_id,
            session: Label::new("a-session").unwrap(),
            slot: 0,
            group: UnitGroup {
                unit: "a.service".to_owned(),
                boot_id: 1,
                inode: 2,
            },
        };
        drop(launches.begin(opened).unwrap());
    }

    fn marks(&self) -> usize {
        fs::read_dir(self.0.join("stop")).unwrap().count()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What the helper makes of `sent`, what it sends back after its greeting, and whether
/// it opened the folders.
fn serve(world: &World, sent: &[u8]) -> (Option<Box<Launch>>, Vec<u8>, bool) {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    write_greeting(&mut theirs).unwrap();
    theirs.write_all(sent).unwrap();
    theirs.shutdown(std::net::Shutdown::Write).unwrap();
    let mut channel = Channel::new(ours).unwrap();
    let opened = Cell::new(false);
    let launch = first(&mut channel, || {
        opened.set(true);
        world.folders()
    })
    .unwrap();
    drop(channel);
    let mut told = Vec::new();
    theirs.read_to_end(&mut told).unwrap();
    let mut greeting = Vec::new();
    write_greeting(&mut greeting).unwrap();
    assert!(told.starts_with(&greeting), "{told:?}");
    (launch, told.split_off(greeting.len()), opened.get())
}

fn question(question: Question) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_question(&mut bytes, question).unwrap();
    bytes
}

fn answered(world: &World, asked: Question) -> Answer {
    let (launch, told, opened) = serve(world, &question(asked));
    assert!(launch.is_none() && opened);
    read_answer(&mut told.as_slice()).unwrap()
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[test]
fn a_question_is_answered_for_the_user_that_the_kernel_names() {
    let world = World::new("mine");
    world.launch(me(), 1);
    world.launch(me() + 1, 2);
    let listed = match answered(&world, Question::List) {
        Answer::Listed { launches, whole } => {
            assert!(whole);
            launches.iter().map(|l| l.request_id).collect::<Vec<_>>()
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(listed, [1]);
    let there = Answer::There(Stage::Preparing);
    assert_eq!(answered(&world, Question::Ended(1)), there);
    assert_eq!(answered(&world, Question::Ended(2)), Answer::Unknown);
    assert_eq!(answered(&world, Question::Stop(2)), Answer::Unknown);
    assert_eq!(world.marks(), 0);
    assert_eq!(answered(&world, Question::Stop(1)), Answer::Accepted);
    assert_eq!(world.marks(), 1);
}

#[test]
fn a_launch_is_handed_on_and_nothing_is_said_or_opened() {
    let world = World::new("launch");
    let mut sent = Vec::new();
    write_ask(&mut sent, &Ask::Launch(Box::new(order()))).unwrap();
    let (launch, told, opened) = serve(&world, &sent);
    assert_eq!(launch, Some(Box::new(order())));
    assert!(told.is_empty() && !opened);
}

#[test]
fn anything_else_starts_nothing() {
    let world = World::new("else");
    let mut go = Vec::new();
    write_ask(&mut go, &Ask::Go).unwrap();
    let mut check = Vec::new();
    write_check(&mut check, &Label::new("explorer").unwrap()).unwrap();
    for sent in [go, check, b"\0\0\0\x01\xff".to_vec()] {
        let (launch, told, opened) = serve(&world, &sent);
        assert!(launch.is_none() && !opened);
        assert!(told.len() <= REPLY_MAX);
        let refused = Reply::Refused(Reason::InvalidOrder, Left::NOTHING);
        assert_eq!(decode_reply_message(&told), Ok(refused), "{sent:?}");
    }
    // It said nothing more after its greeting.
    let (launch, told, opened) = serve(&world, &[]);
    assert!(launch.is_none() && told.is_empty() && !opened);
}

#[test]
fn folders_that_cannot_be_used_are_no_answer() {
    let world = World::new("folders");
    world.launch(me(), 1);
    fs::remove_dir_all(world.0.join("stop")).unwrap();
    for asked in [Question::List, Question::Ended(1), Question::Stop(1)] {
        assert_eq!(answered(&world, asked), Answer::NotAnswered);
    }
}

#[test]
fn a_caller_of_another_version_is_told_ours_and_nothing_more() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    theirs
        .write_all(&[&b"zcage:"[..], &(VERSION + 1).to_be_bytes()].concat())
        .unwrap();
    theirs.write_all(&question(Question::List)).unwrap();
    let mut channel = Channel::new(ours).unwrap();
    let launch = first(&mut channel, || panic!("asked for the folders")).unwrap();
    assert!(launch.is_none());
    drop(channel);
    let mut told = Vec::new();
    // What was not read makes the end of this a reset, after what was sent.
    let _ = theirs.read_to_end(&mut told);
    let mut greeting = Vec::new();
    write_greeting(&mut greeting).unwrap();
    assert_eq!(told, greeting);
}
