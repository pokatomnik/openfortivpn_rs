use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::{Flock, FlockArg};
use nix::libc;

use crate::logger;

#[derive(Debug)]
pub(super) struct AppliedRoutesFile {
    file: Flock<File>,
    pub(super) path: PathBuf,
}

impl AppliedRoutesFile {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        // The system VPN runs as root and the journal lives in a shared directory.
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe permissions or file type for the VPN route journal",
            ));
        }

        let file = Flock::lock(file, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, err)| io::Error::from(err))?;
        if !same_file(&file, path)? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "VPN route journal path changed while acquiring the lock",
            ));
        }

        let journal = Self {
            file,
            path: path.to_owned(),
        };
        journal.file.set_len(0)?;
        Ok(journal)
    }

    pub(super) fn append(&mut self, route: &str) -> io::Result<()> {
        let line = format!("{}\n", route.escape_debug());
        self.file.write_all(line.as_bytes())
    }
}

impl Drop for AppliedRoutesFile {
    fn drop(&mut self) {
        if same_file(&self.file, &self.path).unwrap_or(false) {
            if let Err(err) = fs::remove_file(&self.path) {
                logger::warn(&format!("could not remove {}: {err}", self.path.display()));
            }
        }
    }
}

fn same_file(file: &File, path: &Path) -> io::Result<bool> {
    let opened = file.metadata()?;
    let on_disk = fs::symlink_metadata(path)?;
    Ok(opened.dev() == on_disk.dev() && opened.ino() == on_disk.ino())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_stale_contents_without_truncating_an_active_journal() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("routes");
        fs::write(&path, "stale\n").unwrap();

        let mut journal = AppliedRoutesFile::open(&path).unwrap();
        journal.append("192.0.2.0/24").unwrap();
        assert!(AppliedRoutesFile::open(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "192.0.2.0/24\n");

        drop(journal);
        assert!(!path.exists());
    }

    #[test]
    fn refuses_to_overwrite_a_symlink_target() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("routes");
        let target = temp.path().join("unrelated");
        fs::write(&target, "original\n").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        assert!(AppliedRoutesFile::open(&path).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original\n");
    }
}
