//! What `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` do to a program of the
//! repository, for the tests of `kmipkit-probe` and `kmipkit-verify`.

use std::path::Path;
use std::process::Command;

/// Runs `program`, which must fail to connect, with the two variables, and
/// gives what it wrote on the standard error.
fn run(mut program: Command, level: Option<&str>, file: Option<&Path>) -> String {
    program
        .env_remove("KMIPKIT_LOG")
        .env_remove("KMIPKIT_LOG_FILE");
    if let Some(level) = level {
        program.env("KMIPKIT_LOG", level);
    }
    if let Some(file) = file {
        program.env("KMIPKIT_LOG_FILE", file);
    }
    let output = program.output().unwrap();
    assert!(!output.status.success(), "there is no server to reach");
    String::from_utf8(output.stderr).unwrap()
}

/// A copy of `program` in `directory` that runs with a group that who starts it
/// does not run with. None, and it says so, for a user with one group, or where
/// the file system gives no rights to a program.
#[cfg(target_os = "linux")]
pub fn with_more_rights(program: impl AsRef<Path>, directory: &Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
    let copy = |program: &Path, name: &str, group: u32| {
        let copy = directory.join(name);
        std::fs::copy(program, &copy).ok()?;
        chown(&copy, None, Some(group)).ok()?;
        let mode = std::fs::Permissions::from_mode(0o2755);
        std::fs::set_permissions(&copy, mode).ok()?;
        Some(copy)
    };
    let groups = Command::new("id").arg("-G").output().ok()?.stdout;
    let own = std::fs::metadata("/proc/self").ok()?.gid();
    let groups = String::from_utf8(groups).ok()?;
    // 1, which is of nobody here, for root.
    let groups = (groups
        .split_whitespace()
        .filter_map(|group| group.parse().ok()))
    .chain([1]);
    for group in groups.filter(|group| *group != own) {
        // What the kernel says of one that only prints it.
        let says = copy(Path::new("/usr/bin/id"), "id", group)
            .and_then(|id| Command::new(id).arg("-g").output().ok())
            .is_some_and(|said| said.stdout == format!("{group}\n").as_bytes());
        if says {
            return copy(program.as_ref(), "more-rights", group);
        }
    }
    eprintln!("SKIPPED: no program can be given more rights here");
    None
}

/// The lines of the library's logs in `text`: `<time> <LEVEL> <target>: `
/// and `conn=`.
fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains(": conn=") && line.as_bytes().get(10) == Some(&b'T'))
        .collect()
}

/// The whole of it. `command` gives the program `name` told to reach a port
/// where nothing listens; `directory` is empty and the test's own.
pub fn check(name: &str, directory: &Path, command: impl Fn() -> Command) {
    // Off by default, whatever the file says.
    let file = directory.join("off.log");
    let said = run(command(), None, Some(&file));
    assert!(lines(&said).is_empty(), "{said}");
    assert!(!file.exists());

    // To the standard error, as the C library writes them.
    let said = run(command(), Some("Debug"), None);
    let found = lines(&said);
    let first = format!("INFO  {name}: conn=- call=- logs at debug, from KMIPKIT_LOG, to the ");
    assert!(
        found[0][25..].starts_with(&first) && found[0].ends_with("the standard error"),
        "{said}"
    );
    assert!(
        found
            .iter()
            .any(|line| line.contains(" DEBUG kmipkit::transport: conn=")),
        "{said}"
    );
    for line in &found {
        assert!(line.as_bytes()[23] == b'Z' && line.is_ascii(), "{line}");
    }

    // To a file of its owner only, appended to.
    let file = directory.join("kmipkit.log");
    for times in 1..=2 {
        let said = run(command(), Some("info"), Some(&file));
        assert!(lines(&said).is_empty(), "{said}");
        let written = std::fs::read_to_string(&file).unwrap();
        let starts = written.matches("to the file KMIPKIT_LOG_FILE names\n");
        assert_eq!(starts.count(), times, "{written}");
        assert!(!written.contains(" DEBUG "), "{written}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Nothing of the environment's in a program with more rights than who started
    // it, a wrong value neither.
    #[cfg(target_os = "linux")]
    if let Some(copy) = with_more_rights(command().get_program(), directory) {
        let file = directory.join("more-rights.log");
        for level in ["debug", "loud"] {
            let mut program = Command::new(&copy);
            program.args(command().get_args());
            let said = run(program, Some(level), Some(&file));
            assert!(!file.exists() && !said.contains("KMIPKIT_LOG"), "{said}");
            let mut program = Command::new(&copy);
            program.args(command().get_args());
            let said = run(program, Some(level), None);
            assert!(lines(&said).is_empty(), "{said}");
        }
    }

    // A value that is not a level: one line, and no logs.
    let said = run(command(), Some("loud"), None);
    let complaint = "KMIPKit: KMIPKIT_LOG=\"loud\" is not a level (off, error, warn, info, debug, \
                     trace): the library's logs stay off";
    assert_eq!(said.matches("KMIPKIT_LOG").count(), 1, "{said}");
    assert!(said.lines().any(|line| line == complaint), "{said}");
    assert!(lines(&said).is_empty(), "{said}");
}
