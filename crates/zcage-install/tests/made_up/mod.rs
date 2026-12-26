//! A folder that stands for a machine, with files for the tools for accounts.

use std::fs;
use std::path::Path;
use zcage_install::real::Real;

pub const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nme:x:1000:1000::/home/me:/bin/sh\n";
pub const GROUP: &str = "root:x:0:\nme:x:1000:\nother:x:999:me\n";
const DEFS: &str = "# SYS_UID_MAX 5\nSYS_UID_MAX\t\t  998\nSUB_UID_MIN 100000\n";

/// A folder with the files that the tools for accounts work on.
pub fn made_up(name: &str, ranges: &str) -> Real {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("real-{name}"));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("etc")).unwrap();
    for (file, text) in [
        ("passwd", PASSWD),
        ("group", GROUP),
        ("shadow", "root:*:1::::::\nme:!:1::::::\n"),
        ("gshadow", "root:*::\nme:!::\nother:!::me\n"),
        ("subuid", ranges),
        ("subgid", ranges),
        ("login.defs", DEFS),
    ] {
        fs::write(root.join("etc").join(file), text).unwrap();
    }
    Real {
        root,
        ..Real::new()
    }
}
