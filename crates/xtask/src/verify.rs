//! `cargo xtask verify`: the verification of a server with the programs of
//! every language, one after another, and whether they say the same.
//!
//! The eight programs of `verifications/` are built each time, the libraries
//! they load first: a program or a library left from before a change would
//! measure something else, and the report would not say it. What is built
//! already takes seconds.
//!
//! They run one after another, never at once, because some checks change
//! what the whole server does (*Set Constraints*, *Set Defaults*). What each
//! prints with `--verbose`, one line for each check, is compared with the
//! first: two libraries that say different things of one server are a defect
//! of one of them ([decision 0020](../../../docs/decisions/0020-the-bindings.md)).
//!
//! What is tried is what `--suite` says, and `kmip` without it. A program that
//! does not have the suites yet is said and left out: it is no failure of its
//! language ([decision 0082](../../../docs/decisions/0082-the-verification-in-suites.md)).
//!
//! With `--published` the programs are built on what the registries serve, out of
//! the repository (`published.rs`). Each report says which way it was.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs};

use crate::{published, release};

const USAGE: &str = "\
usage: cargo xtask verify [--languages LIST] [--build-only] [--keep] [--output DIR]
                          [--published [VERSION] [--wait MINUTES]] OPTIONS...

Builds the verification programs, runs them one after another against a KMIP
server, and compares what they say.

  --languages LIST  which, separated by commas: rust, c, java, csharp, cpp, python, go, node. Default: all
  --build-only      build them, and run nothing
  --keep            add what passed to the table of docs/verification-table.md
                    (verifications/results). Only of a server whose checks are
                    published, named by --name: cosmian-kms-5.31.0
  --output DIR      where the reports go, each in a directory with the name of its
                    language, next to comparison.md. Default: target/verify
  --published [VERSION]  with the packages of the registries (crates.io, Maven Central,
                    NuGet, PyPI, npm, the Go proxy, the releases of GitHub) and not with
                    the sources: the program of each language is that of the tag of its
                    package, the newest or the newest up to VERSION, and is built in
                    ~/.cache/kmipkit-verify
  --wait MINUTES    how long to wait for a registry that does not have the version yet.
                    Default: 0
  OPTIONS           those of the programs, the same for all: --host, --ca, --cert,
                    --key, --suite, --transports... (verifications/README.md). With
                    more than one language, --suite all is the suites the eight have

The tools of each language are taken from PATH; GO, MVN and JAVA_HOME say others.
It ends with an error if a program cannot be built or ends with one, or if two
of them do not say the same of a check that both ran.";

/// The outcomes a check may have, as the programs print them.
const OUTCOMES: [&str; 8] = [
    "pass only the flexible way",
    "pass",
    "server refuses",
    "library error",
    "wrong result",
    "not in this version",
    "transport error",
    "not run",
];

/// The suites the eight programs have: what `--suite all` is when more than one
/// runs, so that they try the same.
const SHARED_SUITES: &str = "kmip,post-quantum,agility,data,signing,transfer,client";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Language {
    Rust,
    C,
    Java,
    CSharp,
    Cpp,
    Python,
    Go,
    Node,
}

impl Language {
    pub(crate) const ALL: [Language; 8] = [
        Language::Rust,
        Language::C,
        Language::Java,
        Language::CSharp,
        Language::Cpp,
        Language::Python,
        Language::Go,
        Language::Node,
    ];

    pub(crate) fn key(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::C => "c",
            Language::Java => "java",
            Language::CSharp => "csharp",
            Language::Cpp => "cpp",
            Language::Python => "python",
            Language::Go => "go",
            Language::Node => "node",
        }
    }
}

/// The library a program was built with, as its report says it.
pub(crate) struct Library {
    pub(crate) with: String,
    /// The version the program must say, when it is known.
    pub(crate) version: Option<String>,
}

#[derive(Debug, PartialEq)]
struct Asked {
    languages: Vec<Language>,
    build_only: bool,
    keep: bool,
    /// With the published packages, and up to which version.
    published: Option<Option<String>>,
    wait: Duration,
    output: Option<PathBuf>,
    /// What is given to every program as it came.
    options: Vec<String>,
}

pub fn run(root: &Path, arguments: &[String]) -> Result<(), String> {
    if arguments
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!("{USAGE}");
        return Ok(());
    }
    let asked = asked(arguments)?;
    let host = asked
        .options
        .iter()
        .any(|option| option == "--host" || option.starts_with("--host="));
    if !asked.build_only && !host && env::var_os("KMIPKIT_INTEROP_HOST").is_none() {
        return Err(format!("--host is required\n\n{USAGE}"));
    }
    let target = env::var_os("CARGO_TARGET_DIR").map_or_else(
        || root.join("target"),
        |directory| root.join(PathBuf::from(directory)),
    );

    let (programs, missing) = match &asked.published {
        Some(version) => {
            published::programs(root, &asked.languages, version.as_deref(), asked.wait)?
        }
        None => (from_sources(root, &target, &asked.languages)?, Vec::new()),
    };
    // One left from before the suites would try other rows.
    let (mut programs, waiting): (Vec<_>, Vec<_>) = programs
        .into_iter()
        .partition(|(_, program, _)| has_suites(program));
    let names: Vec<&str> = waiting.iter().map(|(l, _, _)| l.key()).collect();
    if !names.is_empty() && asked.published.is_some() {
        println!(
            "of before the suites: {}. They leave the server without Constraints and Defaults, \
             also if it had its own (verifications/README.md)",
            names.join(", ")
        );
        programs.extend(waiting);
        programs.sort_by_key(|(language, _, _)| Language::ALL.iter().position(|l| l == language));
    } else if !names.is_empty() {
        println!("without the suites yet, and left out: {}", names.join(", "));
    }
    if asked.build_only {
        return if missing.is_empty() {
            Ok(())
        } else {
            Err(missing.join("\n"))
        };
    }

    let output = asked.output.unwrap_or_else(|| target.join("verify"));
    let output = std::path::absolute(&output).map_err(|e| format!("{}: {e}", output.display()))?;
    let options = if programs.len() > 1 {
        shared_suites(asked.options)
    } else {
        asked.options
    };
    let mut runs = Vec::new();
    let mut failed = Vec::new();
    for (language, program, library) in programs {
        println!("\n=== {} ===", language.key());
        let directory = output.join(language.key());
        let (mut said, ended_well) = execute(program, &options, &directory)?;
        if !ended_well {
            failed.push(language.key());
        }
        if let Some(report) = &said.report {
            let version = say_the_library(report, &library.with)?;
            if library.version.is_some() && version != library.version {
                return Err(format!(
                    "{} runs KMIPKit {}, and its package has {}: another library of this machine \
                     was loaded",
                    language.key(),
                    version.as_deref().unwrap_or("of a version it does not say"),
                    library.version.unwrap_or_default()
                ));
            }
        }
        said.with = library.with;
        runs.push((language.key(), said));
    }

    let comparison = compare(&runs);
    let document = document(&runs, &comparison);
    fs::create_dir_all(&output).map_err(|e| format!("{}: {e}", output.display()))?;
    let path = output.join("comparison.md");
    fs::write(&path, &document).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("\n{document}");
    println!(
        "the reports and this comparison are in {}",
        output.display()
    );

    if asked.keep {
        crate::verification_table::add_reports(root, &output, "by hand")?;
    }

    if !missing.is_empty() {
        return Err(missing.join("\n"));
    }
    let idle = idle(&runs);
    if !idle.is_empty() {
        return Err(format!(
            "no check ran in {}: what --only or the other options ask for matches none",
            idle.join(", ")
        ));
    }
    if !failed.is_empty() {
        return Err(format!(
            "did not end well, as it says above: {}",
            failed.join(", ")
        ));
    }
    if comparison.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} check(s) with another outcome in some language",
            comparison.len()
        ))
    }
}

/// The programs of the languages, built with the sources of the repository.
fn from_sources(
    root: &Path,
    target: &Path,
    languages: &[Language],
) -> Result<Vec<(Language, Command, Library)>, String> {
    let tools = Tools { root, target };
    if languages.iter().any(|l| *l != Language::Rust) {
        println!("building the libraries");
        tools.libraries()?;
    }
    let with = published::git(root, &["describe", "--always", "--dirty", "--exclude=*"])?;
    let with = format!("the sources of the repository, at `{}`", with.trim());
    let mut programs = Vec::new();
    for language in languages {
        println!("building the program in {}", language.key());
        let library = Library {
            with: with.clone(),
            version: None,
        };
        programs.push((*language, tools.build(*language)?, library));
    }
    Ok(programs)
}

/// Writes in a report which library the program had, after its first lines,
/// and gives the version that the program read from it.
fn say_the_library(report: &Path, with: &str) -> Result<Option<String>, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", report.display());
    let text = fs::read_to_string(report).map_err(failed)?;
    let Some((before, after)) = text.split_once("run the verification again.\n") else {
        return Err(format!(
            "{}: not the first lines of a report",
            report.display()
        ));
    };
    let version = before.rsplit_once("with KMIPKit ").map(|(_, rest)| {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.');
        rest[..end.unwrap_or(rest.len())].to_string()
    });
    let said =
        format!("{before}run the verification again.\n>\n> **The library:** {with}.\n{after}");
    fs::write(report, said).map_err(failed)?;
    Ok(version.filter(|version| release::is_version(version)))
}

/// Whether a program has the suites: `--list-suites` prints them.
fn has_suites(program: &Command) -> bool {
    let mut again = Command::new(program.get_program());
    again.args(program.get_args()).arg("--list-suites");
    for (name, value) in program.get_envs() {
        if let Some(value) = value {
            again.env(name, value);
        }
    }
    let output = again.stderr(Stdio::null()).output();
    output.is_ok_and(|output| output.status.success())
}

/// The options with `all` of `--suite` written as the suites every program has.
fn shared_suites(options: Vec<String>) -> Vec<String> {
    let mut value = false;
    // `all` has the suite of a product if one is named, as in each program.
    let has_vendor = options
        .iter()
        .any(|option| option == "--vendor" || option.starts_with("--vendor="));
    let all = match has_vendor {
        true => format!("{SHARED_SUITES},vendor"),
        false => SHARED_SUITES.to_owned(),
    };
    let shared = |list: &str| {
        let suites = list.split(',').map(|suite| match suite.trim() {
            "all" => &all,
            other => other,
        });
        suites.collect::<Vec<_>>().join(",")
    };
    options
        .into_iter()
        .map(|option| {
            let is_value = std::mem::replace(&mut value, option == "--suite");
            match option.strip_prefix("--suite=") {
                _ if is_value => shared(&option),
                Some(list) => format!("--suite={}", shared(list)),
                None => option,
            }
        })
        .collect()
}

fn asked(arguments: &[String]) -> Result<Asked, String> {
    let mut asked = Asked {
        languages: Language::ALL.to_vec(),
        build_only: false,
        keep: false,
        published: None,
        wait: Duration::ZERO,
        output: None,
        options: Vec::new(),
    };
    let mut rest = arguments.iter().peekable();
    while let Some(argument) = rest.next() {
        let (name, joined) = match argument.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (argument.as_str(), None),
        };
        // Its version may not be there: what follows is then another option.
        if name == "--published" {
            let next = rest.next_if(|next| joined.is_none() && !next.starts_with('-'));
            let version = joined.or_else(|| next.cloned());
            if let Some(version) = version.as_deref()
                && !release::is_version(version)
            {
                return Err(format!("--published {version}: a version is X.Y.Z"));
            }
            asked.published = Some(version);
            continue;
        }
        let mut value = || {
            joined
                .clone()
                .or_else(|| rest.next().cloned())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match name {
            "--languages" => {
                asked.languages = Vec::new();
                for key in value()?.split(',').map(str::trim) {
                    let language = Language::ALL
                        .into_iter()
                        .find(|language| language.key() == key)
                        .ok_or_else(|| {
                            format!(
                                "--languages {key}: it is one of rust, c, java, csharp, cpp, python, go, node"
                            )
                        })?;
                    if !asked.languages.contains(&language) {
                        asked.languages.push(language);
                    }
                }
            }
            "--output" => asked.output = Some(value()?.into()),
            "--build-only" => asked.build_only = true,
            "--keep" => asked.keep = true,
            "--wait" => {
                let minutes = value()?;
                let minutes: u64 = minutes
                    .parse()
                    .map_err(|_| format!("--wait {minutes}: it is a number of minutes"))?;
                asked.wait = Duration::from_secs(60 * minutes);
            }
            // Given to every program anyway, to compare what they print.
            "--verbose" | "--" => {}
            _ => asked.options.push(argument.clone()),
        }
    }
    Ok(asked)
}

// --- Building ----------------------------------------------------------------

struct Tools<'a> {
    root: &'a Path,
    target: &'a Path,
}

impl Tools<'_> {
    /// The C libraries the programs that are not Rust load: the core's and
    /// the one of crypto-agility.
    fn libraries(&self) -> Result<(), String> {
        build(
            Command::new(tool("CARGO", "cargo"))
                .current_dir(self.root)
                .args(["build", "-p", "kmipkit-ffi", "-p", "kmipkit-agility-ffi"]),
        )
    }

    fn library_file(&self) -> PathBuf {
        self.library_named("kmipkit_c")
    }

    fn agility_library_file(&self) -> PathBuf {
        self.library_named("kmipkit_agility_c")
    }

    fn library_named(&self, name: &str) -> PathBuf {
        let name = format!(
            "{}{name}{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        );
        self.target.join("debug").join(name)
    }

    /// Builds the program of a language, and says how it is run.
    fn build(&self, language: Language) -> Result<Command, String> {
        let root = self.root;
        let debug = self.target.join("debug");
        let project = root.join("verifications/runners").join(language.key());
        let exe = env::consts::EXE_SUFFIX;
        match language {
            Language::Rust => {
                build(
                    Command::new(tool("CARGO", "cargo"))
                        .current_dir(root)
                        .args(["build", "-p", "kmipkit-verify"]),
                )?;
                Ok(Command::new(debug.join(format!("kmipkit-verify{exe}"))))
            }
            Language::C => {
                let program = project.join(format!("kmipkit-verify-c{exe}"));
                // Linked again each time: it holds the path of the libraries,
                // and make does not see that another one is asked for.
                let _ = fs::remove_file(&program);
                build(
                    Command::new("make")
                        .arg("-C")
                        .arg(&project)
                        .arg(format!("KMIPKIT_LIB={}", debug.display())),
                )?;
                Ok(Command::new(program))
            }
            Language::Cpp => {
                let cmake = tool("CMAKE", "cmake");
                let build_dir = self.target.join("verify-cpp");
                let (lib_file, agility_lib_file) = if cfg!(windows) {
                    (
                        debug.join("kmipkit_c.dll.lib"),
                        debug.join("kmipkit_agility_c.dll.lib"),
                    )
                } else {
                    (self.library_file(), self.agility_library_file())
                };
                build(
                    Command::new(&cmake)
                        .arg("-S")
                        .arg(&project)
                        .arg("-B")
                        .arg(&build_dir)
                        .arg(format!("-DKMIPKIT_C_LIBRARY={}", lib_file.display()))
                        .arg(format!(
                            "-DKMIPKIT_AGILITY_C_LIBRARY={}",
                            agility_lib_file.display()
                        ))
                        .arg(format!(
                            "-DKMIPKIT_C_INCLUDE_DIR={}",
                            root.join("crates/kmipkit-ffi/include").display()
                        ))
                        // Visual Studio would put it in a folder `Debug`.
                        .arg(format!(
                            "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG={}",
                            build_dir.display()
                        )),
                )?;
                build(Command::new(&cmake).arg("--build").arg(&build_dir).args([
                    "--config",
                    "Debug",
                    "--parallel",
                    &jobs(),
                ]))?;
                let mut command = Command::new(build_dir.join(format!("kmipkit-verify-cpp{exe}")));
                if cfg!(target_os = "linux") {
                    command.env("LD_LIBRARY_PATH", &debug);
                } else if cfg!(target_os = "macos") {
                    command.env("DYLD_LIBRARY_PATH", &debug);
                } else if cfg!(windows) {
                    let path = env::var_os("PATH").unwrap_or_default();
                    let path = [debug].into_iter().chain(env::split_paths(&path));
                    command.env(
                        "PATH",
                        env::join_paths(path).map_err(|e| format!("PATH: {e}"))?,
                    );
                }
                Ok(command)
            }
            Language::Go => {
                // It writes the .pc files of both libraries, in the folder
                // of the core's package.
                build(
                    Command::new("make")
                        .arg("-C")
                        .arg(root.join("bindings/go-agility"))
                        .arg("pkgconfig")
                        .arg(format!("KMIPKIT_LIB={}", debug.display())),
                )?;
                let program = project.join(format!("kmipkit-verify-go{exe}"));
                // Before what the environment has: OpenSSL may be there.
                let path = env::var_os("PKG_CONFIG_PATH").unwrap_or_default();
                let path = env::join_paths(
                    [root.join("bindings/go/.pkgconfig")]
                        .into_iter()
                        .chain(env::split_paths(&path)),
                )
                .map_err(|e| format!("PKG_CONFIG_PATH: {e}"))?;
                // The library is loaded when the program runs, not copied
                // into it, so it is the one just built.
                build(
                    Command::new(tool("GO", "go"))
                        .current_dir(&project)
                        .env("PKG_CONFIG_PATH", path)
                        .args(["build", "-o"])
                        .arg(&program)
                        .arg("."),
                )?;
                Ok(Command::new(program))
            }
            Language::Java => {
                let maven = tool("MVN", "mvn");
                for (pom, goals) in [
                    ("bindings/java/pom.xml", &["install", "-DskipTests"][..]),
                    (
                        "bindings/java-agility/pom.xml",
                        &["install", "-DskipTests"][..],
                    ),
                    ("verifications/runners/java/pom.xml", &["package"][..]),
                ] {
                    build(
                        Command::new(&maven)
                            .args(["-q", "-B", "-f"])
                            .arg(root.join(pom))
                            .args(goals),
                    )?;
                }
                let java = env::var_os("JAVA_HOME").map_or_else(
                    || PathBuf::from("java"),
                    |home| PathBuf::from(home).join("bin/java"),
                );
                let mut command = Command::new(java);
                command
                    .arg(format!(
                        "-Dkmipkit.library.path={}",
                        self.library_file().display()
                    ))
                    .arg(format!(
                        "-Dkmipkit.agility.library.path={}",
                        self.agility_library_file().display()
                    ))
                    .arg("--enable-native-access=ALL-UNNAMED")
                    .arg("-jar")
                    .arg(project.join("target/kmipkit-verify.jar"));
                Ok(command)
            }
            Language::CSharp => {
                let dotnet = tool("DOTNET", "dotnet");
                let csproj = project.join("KmipKit.Verify/KmipKit.Verify.csproj");
                build(
                    Command::new(&dotnet)
                        .args(["build", "-nologo"])
                        .arg(&csproj),
                )?;
                let mut command = Command::new(&dotnet);
                command
                    .arg(project.join("KmipKit.Verify/bin/Debug/net10.0/KmipKit.Verify.dll"))
                    .env("KMIPKIT_LIBRARY", self.library_file())
                    .env("KMIPKIT_AGILITY_LIBRARY", self.agility_library_file());
                Ok(command)
            }
            Language::Python => {
                // The packages are installed from their folders (`-e`):
                // what runs is the source, and there is nothing to build.
                let program = if cfg!(windows) {
                    project.join(".venv/Scripts/kmipkit-verify-python.exe")
                } else {
                    project.join(".venv/bin/kmipkit-verify-python")
                };
                if !program.exists() {
                    return Err(format!(
                        "{} is not there: verifications/runners/python/README.md#installing says how \
                         it is installed (or leave it out with --languages)",
                        program.display()
                    ));
                }
                let mut command = Command::new(program);
                command
                    .env("KMIPKIT_LIBRARY", self.library_file())
                    .env("KMIPKIT_AGILITY_LIBRARY", self.agility_library_file());
                Ok(command)
            }
            Language::Node => {
                // The battery takes the two packages from their folders.
                let npm = tool("NPM", if cfg!(windows) { "npm.cmd" } else { "npm" });
                // The addon is that of the core, which both use.
                for (package, steps) in [
                    ("bindings/node", &["build:addon", "build"][..]),
                    ("bindings/node-agility", &["build"]),
                ] {
                    let install = &["ci", "--ignore-scripts"][..];
                    let steps = steps.iter().map(|step| vec!["run", step]);
                    for step in std::iter::once(install.to_vec()).chain(steps) {
                        build(
                            Command::new(&npm)
                                .current_dir(root.join(package))
                                .args(step),
                        )?;
                    }
                }
                build(
                    Command::new(&npm)
                        .current_dir(&project)
                        .args(["ci", "--ignore-scripts"]),
                )?;
                let mut command = Command::new(tool("NODE", "node"));
                command
                    .arg(project.join("src/main.ts"))
                    .env("KMIPKIT_LIBRARY", self.library_file())
                    .env("KMIPKIT_AGILITY_LIBRARY", self.agility_library_file());
                Ok(command)
            }
        }
    }
}

/// The tool the variable `name` says, or the one in PATH.
pub(crate) fn tool(name: &str, default: &str) -> PathBuf {
    env::var_os(name).map_or_else(|| default.into(), PathBuf::from)
}

/// How many compilers at once: what CMake's own variable says, or cargo's. With no number,
/// `cmake --parallel` starts one per file with some generators, and the machine runs out of memory.
pub(crate) fn jobs() -> String {
    ["CMAKE_BUILD_PARALLEL_LEVEL", "CARGO_BUILD_JOBS"]
        .iter()
        .find_map(|name| env::var(name).ok()?.parse().ok())
        .or_else(|| std::thread::available_parallelism().ok())
        .map_or(1, NonZeroUsize::get)
        .to_string()
}

/// Runs a step of a build. What it prints is shown if it fails.
pub(crate) fn build(command: &mut Command) -> Result<(), String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command
        .output()
        .map_err(|e| format!("cannot run {program}: {e} (is it installed, and in PATH?)"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{program} failed ({}):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

// --- Running -----------------------------------------------------------------

/// What a program said: the outcome of each check, by its configuration, row
/// and variant, in the order they ran, and the line that counts each
/// configuration.
#[derive(Debug, Default, PartialEq)]
struct Said {
    checks: Vec<(String, String)>,
    counts: Vec<String>,
    /// The file of the report, if one was written.
    report: Option<PathBuf>,
    /// The library it had.
    with: String,
}

impl Said {
    fn read(&mut self, line: &str) {
        if let Some(check) = check(line) {
            self.checks.push(check);
        } else if line.contains(" checks pass, ") {
            self.counts.push(line.to_string());
        } else if let Some(report) = line.strip_prefix("report written to ") {
            self.report = Some(report.into());
        }
    }
}

fn execute(
    mut command: Command,
    options: &[String],
    directory: &Path,
) -> Result<(Said, bool), String> {
    let started = Instant::now();
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .args(options)
        .arg("--verbose")
        .arg("--output")
        .arg(directory)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    let mut said = Said::default();
    let printed = child.stdout.take().expect("piped");
    for line in BufReader::new(printed).split(b'\n') {
        let line = line.map_err(|e| format!("{program}: {e}"))?;
        let line = String::from_utf8_lossy(&line);
        let line = line.trim_end();
        // The checks are in the report; here, how far it is.
        if !line.starts_with('[') {
            println!("{line}");
        }
        said.read(line);
    }
    let status = child.wait().map_err(|e| format!("{program}: {e}"))?;
    println!("{} s", started.elapsed().as_secs());
    Ok((said, status.success()))
}

/// The check a line tells, and its outcome: what kind it is and, if the
/// server refused, the step and the *Result Reason*. The rest of a message
/// has identifiers and dates, which are never the same twice.
fn check(line: &str) -> Option<(String, String)> {
    if !line.starts_with('[') {
        return None;
    }
    let (at, outcome) = OUTCOMES
        .iter()
        .filter_map(|outcome| line.find(&format!(": {outcome}")).map(|at| (at, outcome)))
        // The first in the line, and of those the longest.
        .min_by_key(|(at, outcome)| (*at, std::cmp::Reverse(outcome.len())))?;
    let name = line[..at].to_string();
    // Why, too: the table of the differences shows it.
    if *outcome == "not run" {
        return Some((name, line[at + 2..].to_string()));
    }
    if *outcome != "server refuses" {
        return Some((name, (*outcome).to_string()));
    }
    let parts: Vec<&str> = line[at + 2..].splitn(3, ": ").take(2).collect();
    Some((name, parts.join(": ")))
}

// --- Comparing ---------------------------------------------------------------

/// A check: its name, and what each program says of it, if it has it.
type Row = (String, Vec<Option<String>>);

/// The programs that said nothing of any check: their silence is no proof.
fn idle<'a>(runs: &[(&'a str, Said)]) -> Vec<&'a str> {
    let silent = runs.iter().filter(|(_, said)| said.checks.is_empty());
    silent.map(|(language, _)| *language).collect()
}

/// Whether a program ran a check. One that it does not have, or did not run for
/// whatever reason, says nothing of the server: there is nothing to compare.
fn ran(outcome: &Option<String>) -> bool {
    outcome
        .as_ref()
        .is_some_and(|outcome| !outcome.starts_with("not run"))
}

/// The checks that two programs ran and do not say the same of.
fn compare(runs: &[(&str, Said)]) -> Vec<Row> {
    let differs = |(_, outcomes): &Row| {
        let ran: Vec<_> = outcomes.iter().filter(|outcome| ran(outcome)).collect();
        ran.windows(2).any(|pair| pair[0] != pair[1])
    };
    rows(runs).into_iter().filter(differs).collect()
}

/// Every check that any of the programs has.
fn rows(runs: &[(&str, Said)]) -> Vec<Row> {
    // A name may come more than once (the same row and variant): the first
    // of one run is compared with the first of another.
    let numbered: Vec<BTreeMap<(String, usize), &String>> = runs
        .iter()
        .map(|(_, said)| {
            let mut seen: BTreeMap<&String, usize> = BTreeMap::new();
            said.checks
                .iter()
                .map(|(name, outcome)| {
                    let count = seen.entry(name).or_default();
                    *count += 1;
                    ((name.clone(), *count), outcome)
                })
                .collect()
        })
        .collect();
    let mut names: Vec<&(String, usize)> = numbered.iter().flat_map(BTreeMap::keys).collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .map(|name| {
            let outcomes = numbered.iter().map(|run| run.get(name));
            let outcomes = outcomes.map(|outcome| outcome.map(|outcome| (*outcome).clone()));
            (name.0.clone(), outcomes.collect())
        })
        .collect()
}

fn document(runs: &[(&str, Said)], differences: &[Row]) -> String {
    let mut text = String::from("# The same verification in each language\n\n");
    for (language, said) in runs {
        text += &format!(
            "- **{language}**, {} checks compared, with {}:\n",
            said.checks.len(),
            said.with
        );
        for count in &said.counts {
            text += &format!("  - {count}\n");
        }
    }
    text += "\nFewer than the programs count: one exchange can be the evidence of two rows of the \
             report, and is compared once.\n\n";
    if runs.len() < 2 {
        text += "One language: nothing to compare it with.\n";
        return text;
    }
    // Said, so that a check that a program stopped running is seen.
    let mut partly = Vec::new();
    for (name, outcomes) in rows(runs) {
        let who = runs
            .iter()
            .zip(&outcomes)
            .filter(|(_, outcome)| ran(outcome));
        let who: Vec<&str> = who.map(|((language, _), _)| *language).collect();
        if !who.is_empty() && who.len() < runs.len() {
            partly.push(format!("- {name}: {}\n", who.join(", ")));
        }
    }
    if !partly.is_empty() {
        text += &format!(
            "{} check(s) ran only in the languages named here. That is no difference: the others \
             do not have them, or did not run them.\n\n{}\n",
            partly.len(),
            partly.concat()
        );
    }
    if differences.is_empty() {
        text += "Every check has the same outcome in all that ran it.\n";
        return text;
    }
    text += &format!(
        "{} check(s) have another outcome in some language. Either the server did not do the \
         same twice (run that row again with `--only`), or one of the programs or of the \
         libraries has a defect.\n\n| Check |",
        differences.len()
    );
    for (language, _) in runs {
        text += &format!(" {language} |");
    }
    text += &format!("\n|---|{}\n", "---|".repeat(runs.len()));
    for (name, outcomes) in differences {
        text += &format!("| {} |", name.replace('|', "\\|"));
        for outcome in outcomes {
            let outcome = outcome.as_deref().unwrap_or("did not run");
            text += &format!(" {} |", outcome.replace('|', "\\|"));
        }
        text += "\n";
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(lines: &[&str]) -> Said {
        let mut said = Said::default();
        for line in lines {
            said.read(line);
        }
        said
    }

    #[test]
    fn a_line_is_a_check_and_its_outcome() {
        let of = |line| check(line).expect("a check");
        assert_eq!(
            of("[2.0 TTLV/TLS] Get / a key: pass"),
            ("[2.0 TTLV/TLS] Get / a key".into(), "pass".into())
        );
        assert_eq!(
            of("[2.0 JSON/HTTPS] Get / a key: pass only the flexible way; the standard way: server refuses Get: X: y").1,
            "pass only the flexible way"
        );
        // A row and a variant may have a colon of their own.
        assert_eq!(
            of(
                "[3.0 TTLV/TLS] Batch: ID Placeholder / a: b: server refuses Create: Invalid Message: 5f3a"
            ),
            (
                "[3.0 TTLV/TLS] Batch: ID Placeholder / a: b".into(),
                "server refuses Create: Invalid Message".into()
            )
        );
        assert_eq!(check("server: Acme 1.0"), None);
        assert_eq!(check("[2.0 TTLV/TLS] something else"), None);
    }

    #[test]
    fn what_is_not_the_same_is_found() {
        let rust = said(&[
            "[2.0 TTLV/TLS] Get / a: pass",
            "[2.0 TTLV/TLS] Get / b: server refuses Get: Item Not Found: one",
            "2.0 TTLV/TLS: 1 of 2 checks pass, 0 of them only the flexible way",
        ]);
        let same = said(&[
            "[2.0 TTLV/TLS] Get / a: pass",
            "[2.0 TTLV/TLS] Get / b: server refuses Get: Item Not Found: two",
        ]);
        let other = said(&[
            "[2.0 TTLV/TLS] Get / a: wrong result: 3",
            "[2.0 TTLV/TLS] Get / b: not run: needs --x",
        ]);
        assert_eq!(rust.counts.len(), 1);
        let runs = [("rust", rust), ("c", same)];
        assert!(compare(&runs).is_empty());
        assert!(
            document(&runs, &[]).contains("Every check has the same outcome in all that ran it")
        );
        let [(_, rust), _] = runs;
        let runs = [("rust", rust), ("go", other)];
        let found = compare(&runs);
        assert_eq!(found.len(), 1);
        let text = document(&runs, &found);
        assert!(text.contains("| [2.0 TTLV/TLS] Get / a | pass | wrong result |"));
        assert!(text.contains("- [2.0 TTLV/TLS] Get / b: rust\n"));
    }

    #[test]
    fn what_was_not_run_is_no_outcome() {
        let needs = "[2.1 T] Transfer: x / a: not run: needs --to-host";
        assert_eq!(check(needs).unwrap().1, "not run: needs --to-host");
        let query = "[2.1 T] Transfer: x / a: not run: the server has no Get, as Query says";
        let runs = [("rust", said(&[needs])), ("c", said(&[query]))];
        assert!(compare(&runs).is_empty());
        assert!(!document(&runs, &[]).contains("ran only in"));
    }

    /// The suite `vendor` against Cosmian KMS, with `--published 1.5.0`: Rust alone has
    /// the cases, and the others have a row that says it.
    #[test]
    fn a_row_of_one_language_is_no_difference() {
        let of_rust = [
            ("2.0 JSON/HTTPS", "not in this version"),
            ("2.0 TTLV/HTTPS", "not in this version"),
            ("2.0 TTLV/TLS", "not in this version"),
            (
                "2.1 JSON/HTTPS",
                "pass only the flexible way; the standard way: server refuses Encrypt: x: y",
            ),
            ("2.1 TTLV/HTTPS", "pass"),
            ("2.1 TTLV/TLS", "pass"),
        ];
        let (mut rust, mut other) = (Said::default(), Said::default());
        for (channel, outcome) in of_rust {
            let cases = format!("[{channel}] Those of --vendor-cases / every case: not run");
            rust.read(&format!("{cases}: needs --vendor-cases"));
            rust.read(&format!(
                "[{channel}] Those of the product / AES-GCM-SIV-1: {outcome}"
            ));
            other.read(&format!("{cases}: only the program in Rust"));
            other.read(&format!(
                "[{channel}] Those of the product / every case: not run: only the program in Rust"
            ));
        }
        let runs = [("rust", rust), ("c", other), ("go", Said::default())];
        assert_eq!(rows(&runs).len(), 18);
        assert_eq!(compare(&runs), []);
        let text = document(&runs, &[]);
        assert!(text.contains("6 check(s) ran only in the languages named here"));
        assert!(text.contains("- [2.1 TTLV/TLS] Those of the product / AES-GCM-SIV-1: rust\n"));

        // Two that ran it and disagree are one, whatever is between them.
        let [rust, c, (_, mut go)] = runs;
        go.read("[2.1 TTLV/TLS] Those of the product / AES-GCM-SIV-1: wrong result: x");
        let found = compare(&[rust, c, ("go", go)]);
        let [(name, outcomes)] = &found[..] else {
            panic!("{found:?}")
        };
        assert_eq!(name, "[2.1 TTLV/TLS] Those of the product / AES-GCM-SIV-1");
        assert_eq!(outcomes[1], None);
    }

    #[test]
    fn all_is_what_the_eight_have() {
        let words = |text: &str| text.split(' ').map(String::from).collect::<Vec<_>>();
        let all = format!("--suite {SHARED_SUITES} --only all");
        assert_eq!(shared_suites(words("--suite all --only all")), words(&all));
        let joined = format!("--suite=load,{SHARED_SUITES}");
        assert_eq!(shared_suites(words("--suite=load,all")), [joined]);
        let vendor = format!("--vendor cosmian --suite {SHARED_SUITES},vendor");
        let asked = words("--vendor cosmian --suite all");
        assert_eq!(shared_suites(asked), words(&vendor));
    }

    #[test]
    fn a_run_without_checks_is_no_proof() {
        let ran = said(&["[2.0 T] A / a: pass"]);
        let runs = [
            ("rust", said(&["2.0 T: 0 of 0 checks pass, 0"])),
            ("c", ran),
        ];
        assert_eq!(idle(&runs), ["rust"]);
    }

    #[test]
    fn a_check_that_runs_twice_is_compared_twice() {
        let twice = said(&["[2.0 T] A / a: pass", "[2.0 T] A / a: wrong result: x"]);
        let other = said(&["[2.0 T] A / a: pass", "[2.0 T] A / a: pass"]);
        assert_eq!(compare(&[("rust", twice), ("c", other)]).len(), 1);
    }

    #[test]
    fn a_report_says_the_library_it_had() {
        let file = env::temp_dir().join(format!("kmipkit-report-{}", std::process::id()));
        let head = "# A\n\n> Written by `x`, with KMIPKit 1.3.0, on a day. Do not edit it: ";
        fs::write(
            &file,
            format!("{head}run the verification again.\n\nThe rest\n"),
        )
        .unwrap();
        assert_eq!(say_the_library(&file, "it").unwrap().unwrap(), "1.3.0");
        let text = fs::read_to_string(&file).unwrap();
        fs::remove_file(&file).unwrap();
        assert!(text.ends_with("again.\n>\n> **The library:** it.\n\nThe rest\n"));
    }

    #[test]
    fn its_own_options_are_not_given_to_the_programs() {
        let words = |text: &str| text.split(' ').map(String::from).collect::<Vec<_>>();
        let found = asked(&words(
            "--languages go,rust --host kms --output=out --transports ttlv-tls --verbose",
        ))
        .unwrap();
        assert_eq!(found.languages, [Language::Go, Language::Rust]);
        assert_eq!(found.output, Some("out".into()));
        assert_eq!(found.options, words("--host kms --transports ttlv-tls"));
        assert_eq!(found.published, None);
        let found = asked(&words("--published --host kms")).unwrap();
        assert_eq!(found.published, Some(None));
        assert_eq!(found.options, words("--host kms"));
        let found = asked(&words("--published 1.3.0 --wait 5 --host kms")).unwrap();
        assert_eq!(found.published, Some(Some("1.3.0".into())));
        assert_eq!(found.wait, Duration::from_secs(300));
        assert!(asked(&words("--published kms")).is_err());
        assert!(asked(&words("--languages perl")).is_err());
        assert!(asked(&words("--languages")).is_err());
    }
}
