//! The host's IDs for the names a policy uses.

use std::collections::BTreeMap;
use std::fmt;
use zcage_policy::{ResourceId, SubjectId};

/// Maps each name to the ID the host issued for it. The loader trusts these.
#[derive(Default)]
pub struct Bindings {
    subjects: BTreeMap<String, SubjectId>,
    resources: BTreeMap<String, ResourceId>,
}

/// The name already has an ID. Replacing it would change what a rule means.
#[derive(Debug, PartialEq, Eq)]
pub struct DuplicateName(pub String);

impl fmt::Display for DuplicateName {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?} is already bound", self.0)
    }
}

impl std::error::Error for DuplicateName {}

impl Bindings {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind_subject(&mut self, name: &str, id: SubjectId) -> Result<(), DuplicateName> {
        bind(&mut self.subjects, name, id)
    }

    /// Resource names are shared by every kind, so one name means one resource.
    pub fn bind_resource(&mut self, name: &str, id: ResourceId) -> Result<(), DuplicateName> {
        bind(&mut self.resources, name, id)
    }

    pub(crate) fn subject(&self, name: &str) -> Option<SubjectId> {
        self.subjects.get(name).copied()
    }

    pub(crate) fn resource(&self, name: &str) -> Option<ResourceId> {
        self.resources.get(name).copied()
    }
}

fn bind<T>(map: &mut BTreeMap<String, T>, name: &str, id: T) -> Result<(), DuplicateName> {
    if map.contains_key(name) {
        return Err(DuplicateName(name.to_owned()));
    }
    map.insert(name.to_owned(), id);
    Ok(())
}
