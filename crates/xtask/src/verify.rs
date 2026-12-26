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

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use std::{env, fs};

const USAGE: &str = "\
usage: cargo xtask verify [--languages LIST] [--build-only] [--output DIR] OPTIONS...

Builds the verification programs, runs them one after another against a KMIP
server, and compares what they say.

  --languages LIST  which, separated by commas: rust, c, java, csharp, cpp, python, go, node. Default: all
  --build-only      build them, and run nothing
  --output DIR      where the reports go, each in a directory with the name of its
                    language, next to comparison.md. Default: target/verify
  OPTIONS           those of the programs, the same for all: --host, --ca, --cert,
                    --key, --suite, --transports... (verifications/README.md). With
                    more than one language, --suite all is the suites the eight have

The tools of each language are taken from PATH; GO, MVN and JAVA_HOME say others.
It ends with an error if a program cannot be built or ends with one, or if two
of them do not say the same of a check.";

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

/// How a program says that what a row tries does not exist in its language:
/// a note of docs/languages.md, and nothing to compare.
const NOT_IN_LANGUAGE: &str = "has no such thing";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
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
    const ALL: [Language; 8] = [
        Language::Rust,
        Language::C,
        Language::Java,
        Language::CSharp,
        Language::Cpp,
        Language::Python,
        Language::Go,
        Language::Node,
    ];

    fn key(self) -> &'static str {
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

#[derive(Debug, PartialEq)]
struct Asked {
    languages: Vec<Language>,
    build_only: bool,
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
    let tools = Tools {
        root,
        target: &target,
    };

    let mut programs = Vec::new();
    if asked.languages.iter().any(|l| *l != Language::Rust) {
        println!("building the libraries");
        tools.libraries()?;
    }
    for language in &asked.languages {
        println!("building the program in {}", language.key());
        programs.push((*language, tools.build(*language)?));
    }
    // One left from before the suites would try other rows.
    let (programs, waiting): (Vec<_>, Vec<_>) = programs
        .into_iter()
        .map(|(language, mut program)| {
            let suites = has_suites(&mut program);
            (language, program, suites)
        })
        .partition(|(_, _, suites)| *suites);
    let waiting: Vec<&str> = waiting.iter().map(|(l, _, _)| l.key()).collect();
    if !waiting.is_empty() {
        println!(
            "without the suites yet, and left out: {}",
            waiting.join(", ")
        );
    }
    if asked.build_only {
        return Ok(());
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
    for (language, program, _) in programs {
        println!("\n=== {} ===", language.key());
        let directory = output.join(language.key());
        let (said, ended_well) = execute(program, &options, &directory)?;
        if !ended_well {
            failed.push(language.key());
        }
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

/// Whether a program has the suites: `--list-suites` prints them.
fn has_suites(program: &mut Command) -> bool {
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
    let shared = |list: &str| {
        let suites = list.split(',').map(|suite| match suite.trim() {
            "all" => SHARED_SUITES,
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
        output: None,
        options: Vec::new(),
    };
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        let (name, joined) = match argument.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (argument.as_str(), None),
        };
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
        let project = root.join("verifications").join(language.key());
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
                    ("verifications/java/pom.xml", &["package"][..]),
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
                    .arg(project.join("KmipKit.Verify/bin/Debug/net8.0/KmipKit.Verify.dll"))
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
                        "{} is not there: verifications/python/README.md#installing says how \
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
fn tool(name: &str, default: &str) -> PathBuf {
    env::var_os(name).map_or_else(|| default.into(), PathBuf::from)
}

/// Runs a step of a build. What it prints is shown if it fails.
fn build(command: &mut Command) -> Result<(), String> {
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
}

impl Said {
    fn read(&mut self, line: &str) {
        if let Some(check) = check(line) {
            self.checks.push(check);
        } else if line.contains(" checks pass, ") {
            self.counts.push(line.to_string());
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
    // Why, too: that two say another reason is a difference.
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

/// A check whose outcome is not the same in all: its name, and the outcome
/// in each run, if it ran there.
type Difference = (String, Vec<Option<String>>);

/// The programs that said nothing of any check: their silence is no proof.
fn idle<'a>(runs: &[(&'a str, Said)]) -> Vec<&'a str> {
    let silent = runs.iter().filter(|(_, said)| said.checks.is_empty());
    silent.map(|(language, _)| *language).collect()
}

fn compare(runs: &[(&str, Said)]) -> Vec<Difference> {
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
        .filter_map(|name| {
            let outcomes: Vec<Option<String>> = numbered
                .iter()
                .map(|run| run.get(name).map(|outcome| (*outcome).clone()))
                .collect();
            let there = |outcome: &&Option<String>| {
                let lacks = |text: &String| text.ends_with(NOT_IN_LANGUAGE);
                !outcome.as_ref().is_some_and(lacks)
            };
            let compared: Vec<_> = outcomes.iter().filter(there).collect();
            (!compared.windows(2).all(|pair| pair[0] == pair[1]))
                .then(|| (name.0.clone(), outcomes))
        })
        .collect()
}

fn document(runs: &[(&str, Said)], differences: &[Difference]) -> String {
    let mut text = String::from("# The same verification in each language\n\n");
    for (language, said) in runs {
        text += &format!("- **{language}**, {} checks compared:\n", said.checks.len());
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
    if differences.is_empty() {
        text += "Every check has the same outcome in all of them.\n";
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
        let other = said(&["[2.0 TTLV/TLS] Get / a: wrong result: 3"]);
        assert_eq!(rust.counts.len(), 1);
        let runs = [("rust", rust), ("c", same)];
        assert!(compare(&runs).is_empty());
        assert!(document(&runs, &[]).contains("Every check has the same outcome"));
        let [(_, rust), _] = runs;
        let runs = [("rust", rust), ("go", other)];
        let found = compare(&runs);
        assert_eq!(found.len(), 2);
        let text = document(&runs, &found);
        assert!(text.contains("| [2.0 TTLV/TLS] Get / a | pass | wrong result |"));
        assert!(text.contains("did not run"));
    }

    #[test]
    fn what_was_not_run_says_why_and_a_language_may_lack_it() {
        let needs = "[2.1 T] Transfer: x / a: not run: needs --to-host";
        assert_eq!(check(needs).unwrap().1, "not run: needs --to-host");
        let query = "[2.1 T] Transfer: x / a: not run: the server has no Get, as Query says";
        let runs = [("rust", said(&[needs])), ("c", said(&[query]))];
        assert_eq!(compare(&runs).len(), 1);
        let lacks = "[2.1 T] Transfer: x / a: not run: C has no such thing";
        let runs = [("rust", said(&[needs])), ("c", said(&[lacks]))];
        assert!(compare(&runs).is_empty());
    }

    #[test]
    fn all_is_what_the_eight_have() {
        let words = |text: &str| text.split(' ').map(String::from).collect::<Vec<_>>();
        let all = format!("--suite {SHARED_SUITES} --only all");
        assert_eq!(shared_suites(words("--suite all --only all")), words(&all));
        let joined = format!("--suite=load,{SHARED_SUITES}");
        assert_eq!(shared_suites(words("--suite=load,all")), [joined]);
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
        let once = said(&["[2.0 T] A / a: pass"]);
        assert_eq!(compare(&[("rust", twice), ("c", once)]).len(), 1);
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
        assert!(asked(&words("--languages perl")).is_err());
        assert!(asked(&words("--languages")).is_err());
    }
}
