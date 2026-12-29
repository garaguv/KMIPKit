//! `kmip_log_set`: it never hangs, its `context` can be freed when the
//! header says, and what the program says first is all there is, whatever the
//! environment says. What reaches a function is for `tests/c/logs.c`.
//!
//! The logs are the process's, so the tests of this file take turns.

use std::ffi::{CStr, c_char, c_void};
use std::fmt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use kmipkit_c::item::{kmip_abi_version, kmip_library_version};
use kmipkit_c::logs::*;
use kmipkit_c::status::{KMIP_STATUS_INVALID_ARGUMENT, KMIP_STATUS_OK, kmip_status};

#[path = "../../kmipkit-probe/tests/common/logs.rs"]
#[allow(dead_code)]
mod programs;

fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What `work` gives, done in another thread, which must not hang.
fn in_time<T: Send + 'static>(what: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, finished) = mpsc::channel();
    thread::spawn(move || done.send(work()));
    finished
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("{what} hangs"))
}

fn set(level: u32, function: kmip_log_function, context: usize) -> kmip_status {
    // SAFETY: each test keeps the context as long as the header says.
    unsafe { kmip_log_set(level, function, context as *mut c_void) }
}

fn off() {
    assert_eq!(set(KMIP_LOG_OFF, None, 0), KMIP_STATUS_OK);
}

/// A line of the library's, as any part of it writes one.
fn line() {
    log::info!(target: "kmipkit::client", "conn=- call=- a line");
}

/// Two doors of a function that waits inside: it says that it is in, and
/// stays until told.
struct Gate {
    entered: Mutex<Sender<()>>,
    leave: Mutex<Receiver<()>>,
}

impl Gate {
    fn new() -> (Arc<Gate>, Receiver<()>, Sender<()>) {
        let (entered, is_in) = mpsc::channel();
        let (go, leave) = mpsc::channel();
        let gate = Gate {
            entered: Mutex::new(entered),
            leave: Mutex::new(leave),
        };
        (Arc::new(gate), is_in, go)
    }
}

unsafe extern "C" fn waits(context: *mut c_void, _: u32, _: *const c_char, _: *const c_char) {
    // SAFETY: the test keeps the gate.
    let gate = unsafe { &*context.cast::<Gate>() };
    let _ = gate.entered.lock().unwrap().send(());
    let _ = gate.leave.lock().unwrap().recv();
}

fn address<T>(of: &Arc<T>) -> usize {
    Arc::as_ptr(of) as usize
}

#[test]
fn it_waits_for_the_function_replaced_and_not_for_the_new_one() {
    let _turn = turn();
    let (old, old_is_in, old_leave) = Gate::new();
    let (new, new_is_in, new_leave) = Gate::new();
    assert_eq!(
        set(KMIP_LOG_INFO, Some(waits), address(&old)),
        KMIP_STATUS_OK
    );
    let in_old = thread::spawn(line);
    old_is_in.recv().unwrap();

    let (returned, has_returned) = mpsc::channel();
    let context = address(&new);
    thread::spawn(move || {
        returned
            .send(set(KMIP_LOG_DEBUG, Some(waits), context))
            .unwrap();
    });
    // The level is that of the new one as soon as it is the one set.
    // SAFETY: it takes nothing.
    while unsafe { kmip_log_level() } != KMIP_LOG_DEBUG {
        thread::yield_now();
    }
    // The new one has a line, whose call does not end; the old one has a
    // call running, so `kmip_log_set` has not returned.
    let in_new = thread::spawn(line);
    new_is_in.recv().unwrap();
    assert!(
        has_returned
            .recv_timeout(Duration::from_millis(100))
            .is_err(),
        "kmip_log_set does not wait for the old one"
    );
    old_leave.send(()).unwrap();
    assert_eq!(
        has_returned.recv_timeout(Duration::from_secs(10)),
        Ok(KMIP_STATUS_OK),
        "kmip_log_set waits for the new one"
    );

    drop(old_leave);
    drop(new_leave);
    in_old.join().unwrap();
    in_new.join().unwrap();
    off();
}

static TOGETHER: Barrier = Barrier::new(2);
static STATUSES: Mutex<Vec<kmip_status>> = Mutex::new(Vec::new());

unsafe extern "C" fn turns_off(_: *mut c_void, _: u32, _: *const c_char, _: *const c_char) {
    TOGETHER.wait();
    let status = set(KMIP_LOG_OFF, None, 0);
    STATUSES.lock().unwrap().push(status);
}

#[test]
fn two_threads_turn_the_logs_off_from_inside_the_function() {
    let _turn = turn();
    assert_eq!(set(KMIP_LOG_INFO, Some(turns_off), 0), KMIP_STATUS_OK);
    in_time("kmip_log_set from the function, twice at once", || {
        let threads = [thread::spawn(line), thread::spawn(line)];
        for thread in threads {
            thread.join().unwrap();
        }
    });
    assert_eq!(*STATUSES.lock().unwrap(), [KMIP_STATUS_OK; 2]);
    assert_eq!(unsafe { kmip_log_level() }, KMIP_LOG_OFF);
    in_time("kmip_log_set after that", off);
}

/// What a function that replaces itself from inside leaves running is
/// waited for by the next `kmip_log_set` from outside.
#[test]
fn a_function_replaced_from_inside_is_waited_for_from_outside() {
    struct Leaving {
        gate: Arc<Gate>,
        left: AtomicBool,
    }
    unsafe extern "C" fn leaves(context: *mut c_void, _: u32, _: *const c_char, _: *const c_char) {
        // SAFETY: the test keeps it.
        let leaving = unsafe { &*context.cast::<Leaving>() };
        set(KMIP_LOG_OFF, None, 0);
        // SAFETY: the gate is the test's.
        unsafe {
            waits(
                address(&leaving.gate) as *mut c_void,
                0,
                null_mut(),
                null_mut(),
            )
        };
        leaving.left.store(true, Ordering::SeqCst);
    }
    let _turn = turn();
    let (gate, is_in, leave) = Gate::new();
    let leaving = Arc::new(Leaving {
        gate,
        left: AtomicBool::new(false),
    });
    set(KMIP_LOG_INFO, Some(leaves), address(&leaving));
    let inside = thread::spawn(line);
    is_in.recv().unwrap();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        leave.send(()).unwrap();
    });
    in_time("kmip_log_set from outside", off);
    assert!(leaving.left.load(Ordering::SeqCst), "it did not wait");
    inside.join().unwrap();
}

#[test]
fn a_panic_while_a_line_is_made_leaves_nothing_behind() {
    struct Panics;
    impl fmt::Display for Panics {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("a text that cannot be made (this is the test)")
        }
    }
    /// A text that is made by changing the logs.
    struct Sets;
    impl fmt::Display for Sets {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            off();
            f.write_str("set")
        }
    }
    unsafe extern "C" fn nothing(_: *mut c_void, _: u32, _: *const c_char, _: *const c_char) {}
    let _turn = turn();
    set(KMIP_LOG_INFO, Some(nothing), 0);
    let panicked = thread::spawn(|| log::info!(target: "kmipkit::client", "{Panics}"));
    assert!(panicked.join().is_err());
    in_time("kmip_log_set after a panic", off);
    set(KMIP_LOG_INFO, Some(nothing), 0);
    in_time("kmip_log_set while a line is made", || {
        log::info!(target: "kmipkit::client", "{Sets}");
    });
    in_time("kmip_log_set after that", off);
}

/// `context` can be freed when `kmip_log_set` returns: with lines from
/// several threads all the time, none is given to one freed.
#[test]
fn a_context_is_not_used_once_replaced() {
    static LATE: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn counts(context: *mut c_void, _: u32, _: *const c_char, _: *const c_char) {
        // SAFETY: never freed here, only marked, so that a late call is a
        // failure and not undefined behaviour.
        let freed = unsafe { &*context.cast::<AtomicBool>() };
        thread::yield_now();
        if freed.load(Ordering::SeqCst) {
            LATE.fetch_add(1, Ordering::SeqCst);
        }
    }
    let _turn = turn();
    let stop = Arc::new(AtomicBool::new(false));
    let writers: Vec<_> = (0..4)
        .map(|_| {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    line();
                }
            })
        })
        .collect();
    in_time("kmip_log_set with lines all the time", || {
        let mut before: Option<&'static AtomicBool> = None;
        for _ in 0..300 {
            let context: &'static AtomicBool = Box::leak(Box::default());
            set(
                KMIP_LOG_INFO,
                Some(counts),
                std::ptr::from_ref(context) as usize,
            );
            if let Some(before) = before.replace(context) {
                before.store(true, Ordering::SeqCst);
            }
        }
        off();
        before.unwrap().store(true, Ordering::SeqCst);
    });
    stop.store(true, Ordering::SeqCst);
    for writer in writers {
        writer.join().unwrap();
    }
    assert_eq!(LATE.load(Ordering::SeqCst), 0);
}

/// A program sets the logs while it holds the lock its function takes.
#[test]
fn it_does_not_call_the_function_it_sets() {
    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    unsafe extern "C" fn keeps(_: *mut c_void, _: u32, _: *const c_char, text: *const c_char) {
        // SAFETY: lent for the call.
        let text = unsafe { CStr::from_ptr(text) };
        LINES.lock().unwrap().push(text.to_string_lossy().into());
    }
    let _turn = turn();
    in_time("kmip_log_set with the function's lock held", || {
        let lines = LINES.lock().unwrap();
        set(KMIP_LOG_TRACE, Some(keeps), 0);
        assert!(lines.is_empty());
    });
    line();
    // Nor a line that is not the library's.
    log::error!(target: "kmipkit_other", "of another crate");
    assert_eq!(*LINES.lock().unwrap(), ["conn=- call=- a line"]);
    off();
}

/// What marks the hint of a failure is the library's: any other line, and
/// what comes before the hint, is given as it is.
#[test]
fn only_the_hint_of_a_failure_is_in_the_names_of_c() {
    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    unsafe extern "C" fn keeps(_: *mut c_void, _: u32, _: *const c_char, text: *const c_char) {
        // SAFETY: lent for the call.
        let text = unsafe { CStr::from_ptr(text) };
        LINES.lock().unwrap().push(text.to_string_lossy().into());
    }
    let _turn = turn();
    set(KMIP_LOG_DEBUG, Some(keeps), 0);
    // A server whose words are those of a hint: the library's client.
    struct Refuses;
    impl kmipkit::transport::Transport for Refuses {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
            Err(kmipkit::transport::Error::Http(
                "no; hint: see `ClientBuilder::https`".into(),
            ))
        }
    }
    let mut client = kmipkit::Client::over(Refuses, kmipkit::Version::V2_1);
    client.get("1").send().unwrap_err();
    off();
    let lines = LINES.lock().unwrap().clone();
    let failed = lines
        .iter()
        .find(|line| line.contains("call failed"))
        .unwrap();
    let (failure, hint) = failed.split_once("; hint: ").unwrap();
    assert!(
        failure.ends_with("no; hint\\u{3a} see `ClientBuilder::https`"),
        "{failed}"
    );
    assert!(hint.contains("`kmip_options"), "{failed}");
    assert!(!hint.contains("ClientBuilder"), "{failed}");
}

/// The program of [`what_the_program_says_first_is_all_there_is`], in a
/// process of its own: `KMIP_TEST_FIRST` says what it calls first.
#[test]
#[ignore = "run by what_the_program_says_first_is_all_there_is"]
fn a_program_that_speaks_first() {
    unsafe extern "C" fn nothing(_: *mut c_void, _: u32, _: *const c_char, _: *const c_char) {}
    let level = || unsafe { kmip_log_level() };
    match std::env::var("KMIP_TEST_FIRST").as_deref() {
        Ok("off") => {
            assert_eq!(set(KMIP_LOG_OFF, None, 0), KMIP_STATUS_OK);
            assert_eq!(level(), KMIP_LOG_OFF);
        }
        Ok("function") => {
            assert_eq!(set(KMIP_LOG_INFO, Some(nothing), 0), KMIP_STATUS_OK);
            assert_eq!(level(), KMIP_LOG_INFO);
        }
        // What every binding does: it asks what library it has loaded.
        Ok("versions") => {
            assert_ne!(unsafe { kmip_abi_version() }, 0);
            assert!(!unsafe { kmip_library_version() }.is_null());
            assert_eq!(set(KMIP_LOG_OFF, None, 0), KMIP_STATUS_OK);
            assert_eq!(level(), KMIP_LOG_OFF);
        }
        // Nothing was said: the environment holds.
        Ok("mistake") => {
            assert_eq!(set(9, None, 0), KMIP_STATUS_INVALID_ARGUMENT);
            assert_eq!(level(), KMIP_LOG_DEBUG);
        }
        // Nor is there an environment to hold, with more rights.
        Ok("nothing") => assert_eq!(level(), KMIP_LOG_OFF),
        // The mistake changed nothing: the program still speaks first.
        Ok("corrected") => {
            assert_eq!(set(9, None, 0), KMIP_STATUS_INVALID_ARGUMENT);
            assert_eq!(set(KMIP_LOG_OFF, None, 0), KMIP_STATUS_OK);
            assert_eq!(level(), KMIP_LOG_OFF);
        }
        other => panic!("{other:?}"),
    }
    line();
}

/// Who starts a program with more rights than their own (setuid) wrote its
/// environment, and would choose a file that it writes.
#[test]
#[cfg(target_os = "linux")]
fn the_environment_says_nothing_to_a_program_with_more_rights() {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("logs-more-rights");
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let program = std::env::current_exe().unwrap();
    let Some(program) = programs::with_more_rights(program, &directory) else {
        return;
    };
    for file in [Some(directory.join("a.log")), None] {
        let mut program = Command::new(&program);
        program
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("a_program_that_speaks_first")
            .env("KMIP_TEST_FIRST", "nothing")
            .env("KMIPKIT_LOG", "debug")
            .env_remove("KMIPKIT_LOG_FILE");
        if let Some(file) = &file {
            program.env("KMIPKIT_LOG_FILE", file);
        }
        let output = program.output().unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{errors}");
        assert!(!errors.contains("kmipkit::"), "{errors}");
        assert!(!file.is_some_and(|file| file.exists()));
    }
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn what_the_program_says_first_is_all_there_is() {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("logs-first");
    std::fs::create_dir_all(&directory).unwrap();
    for first in ["off", "function", "versions", "mistake", "corrected"] {
        for level in ["debug", "loud"] {
            if (first, level) == ("mistake", "loud") {
                continue;
            }
            let file = directory.join(format!("{first}.log"));
            let _ = std::fs::remove_file(&file);
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "--nocapture"])
                .arg("a_program_that_speaks_first")
                .env("KMIP_TEST_FIRST", first)
                .env("KMIPKIT_LOG", level)
                .env("KMIPKIT_LOG_FILE", &file)
                .output()
                .unwrap();
            let errors = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{first}: {errors}");
            assert!(!errors.contains("KMIPKit"), "{first}: {errors}");
            assert!(!errors.contains("kmipkit::"), "{first}: {errors}");
            let of_the_environment = first == "mistake";
            assert_eq!(file.exists(), of_the_environment, "{first}, {level}");
        }
    }
}
