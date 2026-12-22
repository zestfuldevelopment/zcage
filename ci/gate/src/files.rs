//! Directory walking, temporary copies and patching.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

pub fn name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

pub fn stem(path: &Path) -> String {
    path.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Sorted direct children.
pub fn entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut entries = std::fs::read_dir(dir)
        .and_then(|read| {
            read.map(|e| Ok(e?.path()))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort();
    Ok(entries)
}

/// Every file below `dir`. Symlinks are refused: they can point outside the
/// reviewed tree.
pub fn tree(dir: &Path) -> Result<Vec<PathBuf>, String> {
    walk(dir, None)
}

fn walk(dir: &Path, skip: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    for path in entries(dir)? {
        if Some(path.as_path()) == skip {
            continue;
        }
        let kind = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .file_type();
        if kind.is_symlink() {
            return Err(format!("{}: symlinks are not allowed", path.display()));
        }
        if kind.is_dir() {
            found.extend(walk(&path, skip)?);
        } else {
            found.push(path);
        }
    }
    Ok(found)
}

/// Copy `from`, leaving out its own build directory. A `target` directory any
/// deeper is source like any other: `mod target;` compiles it.
pub fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    for path in walk(from, Some(&from.join("target")))? {
        let relative = path.strip_prefix(from).map_err(|e| e.to_string())?;
        let destination = to.join(relative);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::copy(&path, &destination).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Apply `patch` inside `dir`. It must apply exactly and change something.
pub fn apply(dir: &Path, patch: &Path) -> Result<(), String> {
    let snapshot = || -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
        tree(dir)?
            .into_iter()
            .map(|p| {
                let bytes = std::fs::read(&p).map_err(|e| e.to_string())?;
                Ok((p, bytes))
            })
            .collect()
    };
    let before = snapshot()?;
    let patch = patch.canonicalize().map_err(|e| e.to_string())?;
    let output = Command::new("git")
        .current_dir(dir)
        // Without this, git apply inside another repository can skip silently.
        .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap_or(dir))
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .arg("apply")
        .arg(&patch)
        .output()
        .map_err(|e| format!("git apply: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    if snapshot()? == before {
        return Err(format!("{}: changed nothing", patch.display()));
    }
    Ok(())
}

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Result<Self, String> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("proof-gate-{}-{n}-{label}", std::process::id()));
        std::fs::create_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        path.canonicalize().map(TempDir).map_err(|e| e.to_string())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Only the directory this value created.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_root_build_directory_is_left_behind() {
        let from = TempDir::new("copy-from").unwrap();
        let to = TempDir::new("copy-to").unwrap();
        for file in ["target/debug/out", "src/target/mod.rs"] {
            let path = from.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        copy_tree(from.path(), to.path()).unwrap();
        assert!(to.path().join("src/target/mod.rs").exists());
        assert!(!to.path().join("target").exists());
        assert_eq!(tree(&from.path().join("src")).unwrap().len(), 1);
    }
}
