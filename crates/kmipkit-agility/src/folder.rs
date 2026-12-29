//! A folder of policies: every `*.yaml` and `*.yml` file in it (not in its
//! folders), each named by the `name:` inside, whatever the file is called.
//! Read by [`Source::folder`](crate::Source::folder) and by the central
//! server alike.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::yaml::{MAX_BYTES, Node};

/// The most policies read from a source: a folder, or what a central server
/// gives.
pub(crate) const MAX_POLICIES: usize = 1024;

/// The most bytes they have together: they are in memory at once.
const MAX_TOTAL: usize = 16 * 1024 * 1024;

/// Adds the `bytes` of a policy to those `read`; an error above
/// [`MAX_TOTAL`].
pub(crate) fn add(read: &mut usize, bytes: usize) -> Result<(), String> {
    *read += bytes;
    if *read > MAX_TOTAL {
        return Err(format!("the policies have over {MAX_TOTAL} bytes together"));
    }
    Ok(())
}

/// A file of the folder.
pub(crate) struct File {
    pub(crate) path: PathBuf,
    /// The policy it names, or why it names none: it cannot be read, is
    /// not a file, is too large, is not a policy's YAML.
    pub(crate) name: Result<String, String>,
    /// Its bytes, if it could be read and is not too large.
    pub(crate) bytes: Vec<u8>,
}

/// The files of `folder` that may hold a policy, in the order of their
/// paths. Links are followed, as Kubernetes mounts a ConfigMap; a folder,
/// a pipe (which would block) or anything else that is not a file is
/// given with the reason. An error if there are more than [`MAX_POLICIES`], or
/// they have more than [`MAX_TOTAL`] bytes.
pub(crate) fn files(folder: &Path) -> Result<Vec<File>, String> {
    let wrong = |why: String| format!("{}: {why}", folder.display());
    let entries = std::fs::read_dir(folder).map_err(|error| wrong(error.to_string()))?;
    let paths = entries.flatten().map(|entry| entry.path()).filter(|path| {
        path.extension()
            .is_some_and(|extension| extension == "yaml" || extension == "yml")
    });
    let mut files: Vec<File> = Vec::new();
    let mut total = 0;
    for path in paths {
        if files.len() == MAX_POLICIES {
            return Err(wrong(format!("it holds over {MAX_POLICIES} policies")));
        }
        let file = read(path);
        add(&mut total, file.bytes.len()).map_err(wrong)?;
        files.push(file);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn read(path: PathBuf) -> File {
    match read_file(&path, MAX_BYTES) {
        Ok(bytes) => File {
            path,
            name: name_of(&bytes),
            bytes,
        },
        Err(error) => File {
            path,
            name: Err(error.to_string()),
            bytes: Vec::new(),
        },
    }
}

/// The bytes of the file at `path`, of at most `most`. A pipe, which would
/// block, or anything else that is not a file is an error.
pub fn read_file(path: &Path, most: usize) -> std::io::Result<Vec<u8>> {
    read_with(path, most, 0)
}

/// [`read_file`], where a link is an error too. On Windows it is up to who calls
/// it to look first.
pub(crate) fn read_no_link(path: &Path, most: usize) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    let flags = libc::O_NOFOLLOW;
    #[cfg(not(unix))]
    let flags = 0;
    read_with(path, most, flags)
}

fn read_with(path: &Path, most: usize, flags: i32) -> std::io::Result<Vec<u8>> {
    let not_a_file = || std::io::Error::other("not a file");
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Another may be in its place by now: a pipe is opened without waiting for
    // who writes in it, and what it is is looked at once it is open.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK | flags);
    #[cfg(not(unix))]
    let _ = flags;
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_a_file());
    }
    let mut bytes = Vec::new();
    file.take(most as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > most {
        let why = format!("over {most} bytes: at most that many are read");
        return Err(std::io::Error::other(why));
    }
    Ok(bytes)
}

/// The text of the file at `path`, of at most `most` bytes.
pub(crate) fn read_text(path: &Path, most: usize) -> std::io::Result<String> {
    let bytes = read_file(path, most)?;
    String::from_utf8(bytes).map_err(|_| std::io::Error::other("not UTF-8 text"))
}

/// The `name:` of the policy in `bytes`.
fn name_of(bytes: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8 text".to_string())?;
    match crate::yaml::document(text).map_err(|problem| problem.to_string())? {
        Node::Map(entries, _) => entries
            .into_iter()
            .find(|(key, _, _)| key == "name")
            .and_then(|(_, _, value)| match value {
                Node::Text(name, _) if !name.is_empty() => Some(name),
                _ => None,
            })
            .ok_or_else(|| "no name: says which policy it is".to_string()),
        _ => Err("not a policy: a mapping was expected".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_the_one_inside() {
        assert_eq!(name_of(b"format: 1\nname: payments\n").unwrap(), "payments");
        assert_eq!(name_of(b"name: \"a b/c\"\n").unwrap(), "a b/c");
        assert!(name_of(b"format: 1\n").unwrap_err().contains("no name:"));
        assert!(name_of(b"- a\n").unwrap_err().contains("mapping"));
        assert!(name_of(b"name: [a]\n").is_err());
        assert!(name_of(&[0xff, 0xfe]).unwrap_err().contains("UTF-8"));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_followed_only_where_it_may_be() {
        let folder = std::env::temp_dir().join(format!("kmipkit-link-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (file, link) = (folder.join("file"), folder.join("link"));
        std::fs::write(&file, "name: a").unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(read_file(&link, 7).unwrap(), b"name: a");
        assert_eq!(read_no_link(&file, 7).unwrap(), b"name: a");
        read_no_link(&link, 7).unwrap_err();
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// What is looked at is the file that was opened: one put in its place
    /// meanwhile, that would wait for ever, is not waited for.
    #[cfg(unix)]
    #[test]
    fn a_pipe_in_the_place_of_a_file_is_not_waited_for() {
        let folder = std::env::temp_dir().join(format!("kmipkit-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let [path, file, pipe] = ["a.yaml", "file", "pipe"].map(|name| folder.join(name));
        std::fs::write(&file, "name: a").unwrap();
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        std::fs::hard_link(&file, &path).unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        let reader = {
            let path = path.clone();
            std::thread::spawn(move || {
                for _ in 0..3000 {
                    match read_file(&path, 7) {
                        Ok(bytes) => assert_eq!(bytes, b"name: a"),
                        Err(error) => assert_eq!(error.to_string(), "not a file"),
                    }
                }
                done.send(()).unwrap();
            })
        };
        // Each in its place at once: the path is never missing.
        let next = folder.join("next");
        let begun = std::time::Instant::now();
        while ended.try_recv().is_err() {
            assert!(begun.elapsed().as_secs() < 60, "it waits for the pipe");
            for one in [&pipe, &file] {
                std::fs::hard_link(one, &next).unwrap();
                std::fs::rename(&next, &path).unwrap();
            }
        }
        reader.join().unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
