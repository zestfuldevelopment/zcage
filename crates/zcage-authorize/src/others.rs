//! The other resources of the store, for whoever walks an input (SEC-PLAT-004).

/// What an input must not contain. A resource that somebody moved into the input is
/// not at its stored path any more, so only the walk over the input can find it.
#[derive(Clone, Debug)]
pub struct Others(Vec<Other>);

#[derive(Clone, Debug)]
struct Other {
    name: String,
    device: u64,
    inode: u64,
    created: u64,
}

impl Others {
    /// All resources of the store but the one at this place.
    #[cfg(target_os = "linux")]
    pub(crate) fn than(at: usize, all: &[crate::Resource]) -> Others {
        let others = all.iter().enumerate().filter(|(n, _)| *n != at);
        let others = others.map(|(_, r)| Other {
            name: r.name.clone(),
            device: r.device,
            inode: r.inode,
            created: r.created,
        });
        Others(others.collect())
    }

    /// For a test of a walk that needs no store.
    #[cfg(feature = "fixtures")]
    pub fn none() -> Others {
        Others(Vec::new())
    }

    /// The name of the resource that this open folder is, whatever its path. One that
    /// cannot be told apart from a resource counts as that one.
    #[cfg(target_os = "linux")]
    pub fn is_one(&self, folder: std::os::fd::BorrowedFd, device: u64, inode: u64) -> Option<&str> {
        let alike = |o: &&Other| (o.device, o.inode) == (device, inode);
        let found = self.0.iter().find(alike)?;
        let another = crate::host::made(folder).is_some_and(|made| made != found.created);
        (!another).then_some(&found.name)
    }
}
