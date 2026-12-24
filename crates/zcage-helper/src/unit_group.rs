//! The control groups below the helper's own unit (SEC-ISO-005, SEC-RES-001).
//!
//! systemd ends them all with the unit, whatever happens to the helper. **This only
//! makes paths.** It refuses to make one if the helper is anywhere else than in a unit
//! of its own, so no other group can be meant.

use crate::group::ROOT;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// The slice of all launches, as the kernel names it.
pub const SLICE: &str = "/zcage.slice";
/// How the name of each instance starts. The rest comes from systemd and ends in the user.
pub const INSTANCE: &str = "zcage-helper@";

/// What each group is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The helper itself. A group with processes cannot hand out limits.
    Helper,
    /// `runsc create` and `runsc delete`.
    Setup,
    Writer,
    Sandbox,
}

impl Part {
    pub const ALL: [Part; 4] = [Part::Helper, Part::Setup, Part::Writer, Part::Sandbox];

    pub fn name(self) -> &'static str {
        match self {
            Part::Helper => "helper",
            Part::Setup => "setup",
            Part::Writer => "writer",
            Part::Sandbox => "sandbox",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not exactly one group of the newer kind.
    NotOneGroup,
    /// Not directly in an instance of the helper's unit.
    OtherUnit,
    /// systemd made the unit for another user.
    OtherUser,
}

impl Refused {
    pub fn name(self) -> &'static str {
        match self {
            Refused::NotOneGroup => "not_one_group",
            Refused::OtherUnit => "not_in_its_unit",
            Refused::OtherUser => "unit_of_another_user",
        }
    }
}

/// The group of this helper's unit.
#[derive(Debug, PartialEq, Eq)]
pub struct Unit(PathBuf);

impl Unit {
    /// From the text of `/proc/self/cgroup`. `slice` is [`SLICE`], and `user` is who
    /// connected.
    pub fn find(text: &str, slice: &str, user: u32) -> Result<Unit, Refused> {
        let path = text
            .strip_prefix("0::")
            .and_then(|rest| rest.strip_suffix('\n'))
            .filter(|path| !path.contains('\n'))
            .ok_or(Refused::NotOneGroup)?;
        let theirs = path
            .strip_prefix(slice)
            .and_then(|rest| rest.strip_prefix('/'))
            .and_then(user_in)
            .ok_or(Refused::OtherUnit)?;
        if theirs != user {
            return Err(Refused::OtherUser);
        }
        Ok(Unit(Path::new(ROOT).join(&path[1..])))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The same group as [`Unit::group`] for a helper that sees nothing above its unit.
    pub fn seen_from_inside(&self, part: Part) -> PathBuf {
        Path::new(ROOT).join(part.name())
    }

    pub fn group(&self, part: Part) -> PathBuf {
        self.0.join(part.name())
    }
}

/// The user in the name of an instance. `None`: no unit of the helper's has this name.
pub(crate) fn user_in(unit: &str) -> Option<u32> {
    user_of(unit.strip_prefix(INSTANCE)?.strip_suffix(".service")?)
}

/// The user at the end of what `instance_from_socket` in systemd makes of a connection.
/// Read in v252, v255 to v263 and the newest stable releases of v257 to v262:
///
/// - up to v257: `<counter>-<process>-<user>`
/// - from v258: `<counter>-<socket>-<process>-<user>`, and `<process>_<handle>` in
///   place of the process if the kernel can tell that number
///
/// Without credentials it ends in `unknown`, which is refused here.
fn user_of(instance: &str) -> Option<u32> {
    let parts: Vec<&str> = instance.split('-').collect();
    let (counter, socket, process, user) = match parts[..] {
        [counter, process, user] => (counter, None, process, user),
        [counter, socket, process, user] => (counter, Some(socket), process, user),
        _ => return None,
    };
    number::<u32>(counter)?;
    if let Some(socket) = socket {
        number::<u64>(socket)?;
    }
    match process.split_once('_') {
        Some((process, handle)) if socket.is_some() => {
            number::<u32>(process)?;
            number::<u64>(handle)?;
        }
        _ => {
            number::<u32>(process)?;
        }
    }
    number(user)
}

/// Only as systemd writes it, so without a sign or a zero in front.
pub(crate) fn number<T: FromStr + ToString>(text: &str) -> Option<T> {
    text.parse().ok().filter(|n: &T| n.to_string() == text)
}
