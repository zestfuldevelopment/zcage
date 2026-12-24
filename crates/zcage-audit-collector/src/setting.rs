//! The one setting of the audit: how long protected evidence is kept
//! (SEC-AUD-006, SEC-CFG-002). See
//! [the design](../../../docs/design/zb-m1-evidence.md#6-retention).

use rustix::fs::OFlags;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// The place of the setting. Only root can write there.
pub const PATH: &str = "/etc/zcage/audit.json";
/// The days that evidence is kept when nothing sets another number.
pub const DAYS: u32 = 30;
const LONGEST: u64 = 3650;
/// Far more bytes than the setting takes.
const MOST: u64 = 4096;

/// The days that evidence is kept, as `path` says. `None` if something is there
/// that cannot be read or understood: no default is used in its place.
pub fn evidence_days(path: &Path) -> Option<u32> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(DAYS),
        found => found.ok()?,
    };
    // A pipe would otherwise hold the collector until somebody writes to it.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = Vec::new();
    file.take(MOST + 1).read_to_end(&mut text).ok()?;
    if text.len() as u64 > MOST {
        return None;
    }
    let held: Value = serde_json::from_slice(&text).ok()?;
    let known = held.as_object()?.len() == 2 && held["format"] == 1;
    let days = held["evidence_days"].as_u64()?;
    let days = (1..=LONGEST).contains(&days).then_some(days)?;
    u32::try_from(days).ok().filter(|_| known)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn a_setting_is_read_only_if_all_of_it_is_understood() {
        let folder = std::env::temp_dir().join(format!("zc-setting-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        let path = folder.join("audit.json");
        assert_eq!(evidence_days(&path), Some(DAYS));
        let read = |text: &str| {
            fs::write(&path, text).unwrap();
            evidence_days(&path)
        };
        assert_eq!(read(r#"{"format": 1, "evidence_days": 1}"#), Some(1));
        assert_eq!(read(r#"{"evidence_days": 3650, "format": 1}"#), Some(3650));
        let long = format!(
            r#"{{"format": 1, "evidence_days": 30{}}}"#,
            " ".repeat(5000)
        );
        for wrong in [
            "",
            "30",
            "[1, 30]",
            r#"{"format": 1}"#,
            r#"{"evidence_days": 30}"#,
            r#"{"format": 2, "evidence_days": 30}"#,
            r#"{"format": "1", "evidence_days": 30}"#,
            r#"{"format": 1, "evidence_days": 0}"#,
            r#"{"format": 1, "evidence_days": 3651}"#,
            r#"{"format": 1, "evidence_days": 4294967297}"#,
            r#"{"format": 1, "evidence_days": 1.5}"#,
            r#"{"format": 1, "evidence_days": -1}"#,
            r#"{"format": 1, "evidence_days": 30, "other": 1}"#,
            r#"{"format": 1, "evidence_days": 30} {}"#,
            &long,
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
        // There, and not to be read: no default takes its place.
        let good = r#"{"format": 1, "evidence_days": 30}"#;
        fs::write(&path, good).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o0)).unwrap();
        assert_eq!(evidence_days(&path), None);
        fs::remove_file(&path).unwrap();
        symlink(folder.join("nowhere"), &path).unwrap();
        assert_eq!(evidence_days(&path), None);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(evidence_days(&path), None);
        fs::remove_dir(&path).unwrap();
        // Nobody writes to it, and the collector does not wait for one.
        #[cfg(target_os = "linux")]
        {
            let mode = rustix::fs::Mode::from_raw_mode(0o600);
            rustix::fs::mkfifoat(rustix::fs::CWD, &path, mode).unwrap();
            assert_eq!(evidence_days(&path), None);
        }
        fs::remove_dir_all(&folder).unwrap();
    }
}
