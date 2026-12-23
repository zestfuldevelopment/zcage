//! Keeps the unfinished helper off every machine that matters.
//!
//! It prevents an accident. It does not stop someone who sets these up on
//! purpose, and root needs no helper to do harm.

use std::ffi::OsString;
use std::path::Path;
use zcage_protocol::message::Reason;

/// GitHub's own machines have this file, which describes their image.
pub const IMAGE_DATA: &str = "/imagegeneration/imagedata.json";

/// Refuses unless this is a GitHub-hosted machine that is thrown away afterwards.
pub fn only_on_a_disposable_machine(
    variable: impl Fn(&str) -> Option<OsString>,
    image_data: &Path,
) -> Result<(), Reason> {
    let is = |name, wanted: &str| variable(name).is_some_and(|value| value == wanted);
    let disposable = is("GITHUB_ACTIONS", "true")
        && is("RUNNER_ENVIRONMENT", "github-hosted")
        && image_data.is_file();
    disposable.then_some(()).ok_or(Reason::NotDisposable)
}
