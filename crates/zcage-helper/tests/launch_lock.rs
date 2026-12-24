//! SEC-FS-002: no child keeps the lock of a launch whose helper has died. Alone in its
//! own program, because a child of another test could hold a copy of any handle for a
//! moment, until it runs its own program.
#![cfg(target_os = "linux")]

use std::fs;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};
use zcage_helper::launch_file::{Folder, Name, Taken};
use zcage_helper::launch_state::{Opened, UnitGroup};
use zcage_protocol::message::Label;

#[test]
fn a_child_that_survives_does_not_hold_the_lock() {
    let at = std::env::temp_dir().join(format!("zcage-launch-lock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&at);
    fs::create_dir(&at).unwrap();
    let folder = Folder::open(&at).unwrap();
    let opened = Opened {
        user: 1000,
        request_id: 7,
        session: Label::new("a-session").unwrap(),
        slot: 0,
        group: UnitGroup {
            unit: "a.service".to_owned(),
            boot_id: 1,
            inode: 2,
        },
    };
    let name = Name::from(&opened);
    let mut held = folder.begin(opened).unwrap();
    // The handle from the start of a launch, and then the one from a later look.
    for _ in 0..2 {
        assert!(matches!(folder.take(name), Taken::Running));
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        drop(held);
        // `spawn` returns when the child has its new program, and the kernel closes the
        // child's copies of our handles a moment after that.
        let until = Instant::now() + Duration::from_secs(5);
        let mut taken = folder.take(name);
        while matches!(taken, Taken::Running) && Instant::now() < until {
            sleep(Duration::from_millis(1));
            taken = folder.take(name);
        }
        let alive = child.try_wait().unwrap().is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(alive, "the child has to outlive the holder");
        held = match taken {
            Taken::Open(file) => *file,
            other => panic!("{other:?}"),
        };
    }
    fs::remove_dir_all(at).unwrap();
}
