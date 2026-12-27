//! Private temporary directories created fresh, restricted to the current user, and removed with
//! all of their contents when dropped.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::BuildHasher;
use std::io;
use std::path::{Path, PathBuf};

/// How many names [`PrivateStage::in_dir`] tries before giving up.
const ATTEMPTS: u32 = 16;

/// Leaves room for the trailing NUL terminator in both macOS (104 bytes) and Linux (108 bytes) `sun_path`.
#[cfg(unix)]
pub const SOCKET_PATH_LIMIT: usize = 100;

/// A directory created by this process (`0700` on Unix), removed with all of its contents on drop.
#[derive(Debug)]
pub struct PrivateStage {
    path: PathBuf,
}

impl PrivateStage {
    /// Create a new directory inside `parent` (which must already exist), named
    /// `<prefix>-<pid>-<random>`. Existing entries (including symlinks) are left untouched and
    /// another name is tried.
    pub fn in_dir(parent: &Path, prefix: &str) -> io::Result<Self> {
        // Each `RandomState` is keyed from OS randomness, so directory names are not predictable.
        Self::first_free(
            parent,
            (0..ATTEMPTS).map(|attempt| {
                format!(
                    "{prefix}-{}-{:016x}",
                    std::process::id(),
                    RandomState::new().hash_one(attempt)
                )
            }),
        )
    }

    /// Keep a socket's path short enough to bind, even when `parent` resolves to a longer path.
    #[cfg(unix)]
    pub fn for_socket(parent: &Path, prefix: &str, socket_name: &str) -> io::Result<Self> {
        let name_len = prefix.len() + 1 + std::process::id().to_string().len() + 1 + 16;
        let too_long = |path: &Path| {
            path.as_os_str().len() + 1 + name_len + 1 + socket_name.len() > SOCKET_PATH_LIMIT
        };
        let parent = if too_long(parent) || fs::canonicalize(parent).as_deref().is_ok_and(too_long)
        {
            Path::new("/tmp")
        } else {
            parent
        };
        Self::in_dir(parent, prefix)
    }

    /// Path to the staged private directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create the first available name from `names` in `parent` and harden its permissions.
    fn first_free(parent: &Path, names: impl Iterator<Item = String>) -> io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for name in names {
            let path = parent.join(name);
            // `create`, not `create_all`: an existing directory or symlink is refused.
            match builder.create(&path) {
                Ok(()) => {
                    // Owned from here, so any hardening failure cleans up the directory on drop.
                    let stage = Self { path };
                    harden_private_dir(&stage.path)?;
                    return Ok(stage);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no fresh folder name is free",
        ))
    }
}

impl Drop for PrivateStage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Ensure `folder` is a real directory owned by the current user with `0700` permissions on Unix.
///
/// If `folder` does not exist, it is created with mode `0700`. A symlink, non-directory, directory
/// owned by another user, or world-writable directory is rejected without modifying it. An
/// existing directory owned by this user with overly permissive group/other bits is tightened to
/// `0700` via its open directory descriptor.
pub fn harden_private_dir(folder: &Path) -> io::Result<()> {
    match fs::symlink_metadata(folder) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(folder)?;
        }
        Err(error) => return Err(error),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{}: not a folder, so it is left in place and nothing is written there",
                    folder.display()
                ),
            ));
        }
        Ok(_) => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let dir = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(folder)?;
        let opened = dir.metadata()?;
        if !opened.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: not a folder", folder.display()),
            ));
        }
        if opened.uid() != current_euid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: owned by another user (uid {}), so nothing is written there",
                    folder.display(),
                    opened.uid()
                ),
            ));
        }
        let mode = opened.mode() & 0o777;
        if mode & 0o002 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: world-writable (mode {mode:o}), so nothing is written there; it must be 0700",
                    folder.display()
                ),
            ));
        }
        if mode & 0o077 != 0 {
            dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Effective UID of the current process.
#[cfg(unix)]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// A folder under the temp directory for one test case, removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "ssh-agent-private-stage-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Scratch(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_staging_checks_both_the_given_and_resolved_parent() {
        let tmp = Path::new("/tmp");
        let short = PrivateStage::in_dir(tmp, "short").unwrap();
        let long = short.path().join("x".repeat(SOCKET_PATH_LIMIT));
        fs::create_dir(&long).unwrap();
        let alias = short.path().join("link");
        std::os::unix::fs::symlink(&long, &alias).unwrap();
        for (parent, expected) in [
            (short.path(), short.path()),
            (long.as_path(), tmp),
            (alias.as_path(), tmp),
        ] {
            let stage = PrivateStage::for_socket(parent, "stage", "s.sock").unwrap();
            assert_eq!(stage.path().parent(), Some(expected));
            assert!(stage.path().join("s.sock").as_os_str().len() <= SOCKET_PATH_LIMIT);
        }
    }

    #[test]
    fn a_stage_is_a_fresh_private_folder_that_goes_with_all_it_holds_when_dropped() {
        let scratch = Scratch::new("fresh");
        let parent = scratch.path();
        let stage = PrivateStage::in_dir(parent, "stage").unwrap();
        let twin = PrivateStage::in_dir(parent, "stage").unwrap();
        let path = stage.path().to_path_buf();
        assert_ne!(path, twin.path());
        assert_eq!(path.parent(), Some(parent));
        assert!(
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("stage-")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        fs::create_dir(path.join("inner")).unwrap();
        fs::write(path.join("inner/file"), "staged").unwrap();
        drop(stage);
        assert!(!path.exists());
        assert!(twin.path().is_dir(), "the other stage stays");
    }

    #[test]
    fn a_taken_name_is_left_alone_and_the_next_one_is_made() {
        let scratch = Scratch::new("taken");
        let parent = scratch.path();
        fs::create_dir_all(parent.join("taken")).unwrap();
        fs::write(parent.join("taken/kept"), "kept").unwrap();
        let names = || ["taken", "free"].into_iter().map(str::to_owned);
        let stage = PrivateStage::first_free(parent, names()).unwrap();
        assert_eq!(stage.path(), parent.join("free"));
        let none = PrivateStage::first_free(parent, names()).unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::AlreadyExists);
        drop(stage);
        assert_eq!(
            fs::read_to_string(parent.join("taken/kept")).unwrap(),
            "kept"
        );
    }

    #[cfg(unix)]
    #[test]
    fn harden_private_dir_refuses_symlinks_and_world_writable_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new("harden");
        let real = scratch.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = scratch.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(harden_private_dir(&link).is_err());

        let wide = scratch.path().join("wide");
        fs::create_dir(&wide).unwrap();
        fs::set_permissions(&wide, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            harden_private_dir(&wide).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
