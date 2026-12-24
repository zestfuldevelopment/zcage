//! SEC-ISO-005, SEC-RES-001: only groups below the helper's own unit.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use zcage_helper::unit_group::{Part, SLICE, Unit};

fn found(text: &str) -> Result<PathBuf, &'static str> {
    let unit = Unit::find(text, SLICE, 1000).map_err(|refused| refused.name())?;
    Ok(unit.path().to_owned())
}

#[test]
fn the_groups_are_below_its_own_unit() {
    let unit = "/sys/fs/cgroup/zcage.slice/zcage-helper@7-4242-1000.service";
    let text = "0::/zcage.slice/zcage-helper@7-4242-1000.service\n";
    assert_eq!(found(text), Ok(PathBuf::from(unit)));
    let unit = Unit::find(text, SLICE, 1000).unwrap();
    let groups = Part::ALL.map(|part| unit.group(part));
    let wanted = ["helper", "setup", "writer", "sandbox"].map(|n| unit.path().join(n));
    assert_eq!(groups, wanted);
    assert!(groups.iter().all(|g| g.parent() == Some(unit.path())));
}

/// From the source of v252 and v255 to v263. The large ones are as large as they get.
#[test]
fn each_form_of_the_name_that_systemd_makes_is_taken() {
    for instance in [
        "7-4242-1000",
        "4294967295-4194304-1000",
        "7-99-4242-1000",
        "7-99-4242_5-1000",
        "0-18446744073709551615-4194304_18446744073709551615-1000",
    ] {
        let path = format!("/zcage.slice/zcage-helper@{instance}.service");
        let wanted = PathBuf::from(format!("/sys/fs/cgroup{path}"));
        assert_eq!(found(&format!("0::{path}\n")), Ok(wanted));
        let other = Unit::find(&format!("0::{path}\n"), SLICE, 1001).unwrap_err();
        assert_eq!(other.name(), "unit_of_another_user");
    }
}

#[test]
fn everything_outside_is_refused() {
    let other = "not_in_its_unit";
    for (path, wanted) in [
        ("/", other),
        ("", other),
        ("/zcage.slice", other),
        ("/zcage.slice/", other),
        // Another slice, one that starts the same, and one further down or up.
        ("/system.slice/zcage-helper@7-4242-1000.service", other),
        ("/zcage.slice2/zcage-helper@7-4242-1000.service", other),
        ("/zcage.slice/a/zcage-helper@7-4242-1000.service", other),
        ("/a/zcage.slice/zcage-helper@7-4242-1000.service", other),
        ("//zcage.slice/zcage-helper@7-4242-1000.service", other),
        ("/zcage.slice//zcage-helper@7-4242-1000.service", other),
        ("/../zcage.slice/zcage-helper@7-4242-1000.service", other),
        // Another unit there, a group below the unit, and one that is gone.
        ("/zcage.slice/zcage-audit.service", other),
        (
            "/zcage.slice/zcage-helper@7-4242-1000.service/helper",
            other,
        ),
        ("/zcage.slice/zcage-helper@7-4242-1000.service/..", other),
        (
            "/zcage.slice/zcage-helper@7-4242-1000.service (deleted)",
            other,
        ),
        // Names that systemd would not make.
        ("/zcage.slice/zcage-helper@.service", other),
        ("/zcage.slice/zcage-helper@7-4242.service", other),
        ("/zcage.slice/zcage-helper@7-unknown.service", other),
        ("/zcage.slice/zcage-helper@7-99-unknown.service", other),
        ("/zcage.slice/zcage-helper@7-4242_5-1000.service", other),
        ("/zcage.slice/zcage-helper@7-99-4242_-1000.service", other),
        ("/zcage.slice/zcage-helper@7-99-_5-1000.service", other),
        (
            "/zcage.slice/zcage-helper@7-99-4242_5_6-1000.service",
            other,
        ),
        ("/zcage.slice/zcage-helper@7-99-4242_05-1000.service", other),
        ("/zcage.slice/zcage-helper@7-99_5-4242-1000.service", other),
        ("/zcage.slice/zcage-helper@7-099-4242-1000.service", other),
        ("/zcage.slice/zcage-helper@07-99-4242-1000.service", other),
        ("/zcage.slice/zcage-helper@7-99-04242-1000.service", other),
        ("/zcage.slice/zcage-helper@7-99-4242-5-1000.service", other),
        (
            "/zcage.slice/zcage-helper@7-99-4242_5-1000_5.service",
            other,
        ),
        (
            "/zcage.slice/zcage-helper@7-18446744073709551616-4242-1000.service",
            other,
        ),
        ("/zcage.slice/zcage-helper@7-x-1000.service", other),
        ("/zcage.slice/zcage-helper@7-4242-01000.service", other),
        ("/zcage.slice/zcage-helper@7-4242-+1000.service", other),
        ("/zcage.slice/zcage-helper@7/4242-1000.service", other),
        ("/zcage.slice/zcage-helper@7-4242-4294968296.service", other),
        // Whoever connected is not who the unit was made for.
        (
            "/zcage.slice/zcage-helper@7-4242-1001.service",
            "unit_of_another_user",
        ),
        (
            "/zcage.slice/zcage-helper@7-4242-100.service",
            "unit_of_another_user",
        ),
    ] {
        assert_eq!(found(&format!("0::{path}\n")), Err(wanted), "{path}");
    }
}

#[test]
fn only_one_group_of_the_newer_kind_counts() {
    let good = "0::/zcage.slice/zcage-helper@7-4242-1000.service";
    for text in [
        String::new(),
        // Cut short.
        good.to_owned(),
        format!("{good}\n{good}\n"),
        format!("1:memory:/x\n{good}\n"),
        format!("{good}\n1:memory:/x\n"),
        good.replace("0::", "1:memory:") + "\n",
    ] {
        assert_eq!(found(&text), Err("not_one_group"), "{text:?}");
    }
    assert!(Path::new(&found(&format!("{good}\n")).unwrap()).is_absolute());
}
