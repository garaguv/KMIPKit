//! Files in folders that others may write in too. What a path leads to can
//! change at any moment: what kind of file it is, whose it is and what
//! replaces it are asked of what was opened, and not of the path again.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;

#[cfg(unix)]
use nix::fcntl::{OFlag, open, openat, renameat};
#[cfg(unix)]
use nix::sys::stat::Mode;
#[cfg(unix)]
use nix::unistd::{UnlinkatFlags, unlinkat};

/// Opens the file at `path` as `options` say. Anything that is not a regular
/// file is an error: a pipe would be waited for without end. So is a link,
/// unless `follow`.
pub(crate) fn open_regular(
    options: &mut OpenOptions,
    path: &Path,
    follow: bool,
) -> io::Result<File> {
    #[cfg(unix)]
    {
        let mut flags = OFlag::O_NONBLOCK;
        flags.set(OFlag::O_NOFOLLOW, !follow);
        std::os::unix::fs::OpenOptionsExt::custom_flags(options, flags.bits());
    }
    let is_link = || !follow && path.is_symlink();
    // On Unix the open refuses it; there, this is for the words.
    if cfg!(not(unix)) && is_link() {
        return Err(io::Error::other("it is a link"));
    }
    match options.open(path) {
        Err(_) if is_link() => Err(io::Error::other("it is a link")),
        opened => regular(opened?),
    }
}

fn regular(file: File) -> io::Result<File> {
    match file.metadata()?.is_file() {
        true => Ok(file),
        false => Err(io::Error::other("it is not a regular file")),
    }
}

/// Why somebody else may have written the file that is as `found`. Elsewhere
/// than on Unix nothing says it: Windows gives a file the permissions of its
/// folder.
#[cfg(unix)]
pub(crate) fn not_private(found: &std::fs::Metadata) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt;
    if found.uid() != nix::unistd::geteuid().as_raw() {
        Some("it is of another user, who may have written anything in it")
    } else if found.mode() & 0o022 != 0 {
        Some(
            "others than its owner can write it, and may have (chmod 600 if they have not; on a \
             disk without permissions, keep it on another)",
        )
    } else {
        None
    }
}

/// The folder of a file, open: what is done in it by name is done there,
/// whatever its path leads to by then.
#[cfg(unix)]
pub(crate) struct Folder(OwnedFd);

/// shortcut: only its path, since the standard library opens nothing relative
/// to a folder; when it does.
#[cfg(not(unix))]
pub(crate) struct Folder(PathBuf);

/// The path of the folder of `file`.
pub(crate) fn folder_of(file: &Path) -> &Path {
    file.parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(unix)]
impl Folder {
    pub(crate) fn of(file: &Path) -> io::Result<Folder> {
        // Who may write in a folder may not always list it: Linux opens it for
        // this without.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const HOW: OFlag = OFlag::O_PATH;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const HOW: OFlag = OFlag::O_RDONLY;
        let flags = HOW | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        Ok(Folder(open(folder_of(file), flags, Mode::empty())?))
    }

    fn at(&self, name: &OsStr, flags: OFlag, mode: Mode) -> io::Result<File> {
        Ok(openat(&self.0, name, flags | OFlag::O_CLOEXEC, mode)?.into())
    }

    /// Opens the regular file `name` to read it.
    pub(crate) fn open(&self, name: &OsStr) -> io::Result<File> {
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        regular(self.at(name, flags, Mode::empty())?)
    }

    /// Makes the file `name`, which must not be there, for its owner alone.
    pub(crate) fn create(&self, name: &OsStr) -> io::Result<File> {
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL;
        self.at(name, flags, Mode::S_IRUSR | Mode::S_IWUSR)
    }

    /// Renames `from` to `to`, over what is there: a link too, and not what it
    /// points to.
    pub(crate) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        Ok(renameat(&self.0, from, &self.0, to)?)
    }

    pub(crate) fn remove(&self, name: &OsStr) -> io::Result<()> {
        Ok(unlinkat(&self.0, name, UnlinkatFlags::NoRemoveDir)?)
    }

    /// Writes the folder to the disk, and with it its renames. One that cannot
    /// be opened or written so (some network disks) is let be.
    pub(crate) fn sync(&self) -> io::Result<()> {
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY;
        let synced = (self.at(OsStr::new("."), flags, Mode::empty()))
            .map_or(Ok(()), |folder| folder.sync_all());
        synced.or_else(|error| match error.kind() {
            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported => Ok(()),
            _ => Err(error),
        })
    }
}

#[cfg(not(unix))]
impl Folder {
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn of(file: &Path) -> io::Result<Folder> {
        Ok(Folder(folder_of(file).to_path_buf()))
    }

    pub(crate) fn open(&self, name: &OsStr) -> io::Result<File> {
        open_regular(OpenOptions::new().read(true), &self.0.join(name), false)
    }

    pub(crate) fn create(&self, name: &OsStr) -> io::Result<File> {
        File::create_new(self.0.join(name))
    }

    pub(crate) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        crate::envelope::replace_file(&self.0.join(from), &self.0.join(to))
    }

    pub(crate) fn remove(&self, name: &OsStr) -> io::Result<()> {
        std::fs::remove_file(self.0.join(name))
    }
}
