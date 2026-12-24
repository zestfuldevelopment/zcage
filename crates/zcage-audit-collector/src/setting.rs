//! The one setting of the audit: how long protected evidence is kept
//! (SEC-AUD-006, SEC-CFG-002). See
//! [the design](../../../docs/design/zb-m1-evidence.md#6-retention).

use std::path::Path;
use zcage_protocol::setting;

/// The place of the setting. Only root can write there.
pub const PATH: &str = "/etc/zcage/audit.json";
/// The days that evidence is kept when nothing sets another number.
pub const DAYS: u32 = 30;
const LONGEST: u64 = 3650;

/// The days that evidence is kept, as `path` says, which belongs to `owner`.
/// `None` if something is there that cannot be read or understood: no default is
/// used in its place.
pub fn evidence_days(path: &Path, owner: u32) -> Option<u32> {
    let Some(text) = setting::read(path, owner).ok()? else {
        return Some(DAYS);
    };
    let mut all = setting::numbers(&text)?;
    let format = all.remove("format")?;
    let days = all.remove("evidence_days")?;
    let known = format == 1 && all.is_empty();
    let days = (1..=LONGEST).contains(&days).then_some(days)?;
    u32::try_from(days).ok().filter(|_| known)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    /// What the file may be and whose is tested where it is read.
    #[test]
    fn a_setting_is_used_only_if_all_of_it_is_understood() {
        let folder = std::env::temp_dir().join(format!("zc-setting-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, Permissions::from_mode(0o755)).unwrap();
        let owner = fs::metadata(&folder).unwrap().uid();
        let path = folder.join("audit.json");
        assert_eq!(evidence_days(&path, owner), Some(DAYS));
        let read = |text: &str| {
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
            evidence_days(&path, owner)
        };
        assert_eq!(read(r#"{"format": 1, "evidence_days": 1}"#), Some(1));
        assert_eq!(read(r#"{"evidence_days": 3650, "format": 1}"#), Some(3650));
        for wrong in [
            "",
            r#"{"format": 1}"#,
            r#"{"evidence_days": 30}"#,
            r#"{"format": 2, "evidence_days": 30}"#,
            r#"{"format": 1, "evidence_days": 0}"#,
            r#"{"format": 1, "evidence_days": 3651}"#,
            r#"{"format": 1, "evidence_days": 4294967297}"#,
            r#"{"format": 1, "evidence_days": 30, "other": 1}"#,
            r#"{"format": 1, "evidence_days": 30, "evidence_days": 3650}"#,
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
        // There, and not to be used: no default takes its place.
        assert_eq!(read(r#"{"format": 1, "evidence_days": 30}"#), Some(DAYS));
        assert_eq!(evidence_days(&path, owner + 1), None);
        fs::remove_file(&path).unwrap();
        symlink(folder.join("nowhere"), &path).unwrap();
        assert_eq!(evidence_days(&path, owner), None);
        fs::remove_dir_all(&folder).unwrap();
    }
}
