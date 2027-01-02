//! `cargo xtask verify --published [VERSION]`: the verification programs on the
//! packages that the registries serve, and not on the sources beside them
//! ([decision 0083](../../../docs/decisions/0083-the-verification-with-the-published-packages.md)).
//!
//! A program uses the functions of its version of the library, so the program
//! of a language is that of the tag of its package. It is copied out of the
//! repository without the sources of the library, where only what was published
//! can answer for them, and is built with the tools of its language: the
//! commands are those of `verifications/README.md`, which a maker of a KMS writes.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use sha2::{Digest, Sha256};

use crate::release::{self, PACKAGES, Package};
use crate::verify::{Language, Library, build, jobs, tool};

const DOWNLOADS: &str = "https://github.com/garaguv/KMIPKit/releases/download";
const GO: &str = "github.com/garaguv/KMIPKit/bindings";

/// How long between one question to a registry and the next.
const AGAIN: Duration = Duration::from_secs(60);

/// What the copy of a program has: the programs, and what they read of the
/// repository, which is none of it the library. That of Rust has all but [`NOT_IN_RUST`].
const COPIED: [&str; 5] = [
    "verifications",
    "tests/common",
    "crates/kmipkit-ffi/examples",
    "bindings/cpp/examples",
    "bindings/csharp/examples",
];

/// The crates of the repository that the program of Rust uses and that ask for
/// the library too: they get the published one, as the program does.
const WITH_THE_LIBRARY: [&str; 1] = ["kmipkit-oasis-player"];

/// What the copy of the program of Rust does not have: the sources of the
/// library. The rest of the repository is there because it is a crate of its
/// workspace, and takes some files of the tools and the examples.
const NOT_IN_RUST: [&str; 6] = [
    ":(exclude)bindings",
    ":(exclude)docs",
    ":(exclude)crates/kmipkit/src",
    ":(exclude)crates/kmipkit-agility/src",
    ":(exclude)crates/kmipkit-ffi",
    ":(exclude)crates/kmipkit-agility-ffi",
];

/// The program of one language and what it needs.
struct Wanted {
    language: Language,
    tag: String,
    /// The package of the core and that of crypto-agility, with their versions.
    packages: [(&'static Package, String); 2],
    /// The version of the C library inside or beside them; in Rust, of the crate.
    library: String,
}

type Program = (Language, Command, Library);

/// The programs built, and what is missing of the others: one that cannot be
/// built says nothing of the rest.
pub(crate) fn programs(
    root: &Path,
    languages: &[Language],
    version: Option<&str>,
    wait: Duration,
) -> Result<(Vec<Program>, Vec<String>), String> {
    let tags = git(root, &["tag", "--list"])?;
    let tags: Vec<&str> = tags.lines().collect();
    if let Some(version) = version
        && !PACKAGES
            .iter()
            .any(|package| tags.contains(&package.tag(version).as_str()))
        && !tags.contains(&format!("v{version}").as_str())
    {
        return Err(format!(
            "--published {version}: no package has that version here (`git fetch --tags` brings \
             the new ones)"
        ));
    }
    let show = |file: &str| git(root, &["show", file]);
    let (mut waiting, mut missing) = every_wanted(languages, version, &tags, &show);

    let work = work()?;
    let started = Instant::now();
    let mut programs = Vec::new();
    loop {
        let mut late = Vec::new();
        for wanted in waiting {
            let lacks = lacks(&wanted, &tags);
            if !lacks.is_empty() {
                late.push((wanted, lacks));
                continue;
            }
            let key = wanted.language.key();
            println!("building the program in {key}, of {}", wanted.tag);
            match program(root, &wanted, &tags, &work.join(key)) {
                Ok(command) => programs.push((wanted.language, command, wanted.library())),
                Err(why) => {
                    println!("{key}: {why}");
                    missing.push(format!("{key}: could not be built, as it says above"));
                }
            }
        }
        if late.is_empty() || started.elapsed() + AGAIN > wait {
            for (wanted, lacks) in late {
                missing.push(format!("{}: {}", wanted.language.key(), lacks.join("; ")));
            }
            return Ok((programs, missing));
        }
        let names: Vec<_> = late
            .iter()
            .map(|(wanted, _)| wanted.language.key())
            .collect();
        println!("waiting for the registry of: {}", names.join(", "));
        waiting = late.into_iter().map(|(wanted, _)| wanted).collect();
        thread::sleep(AGAIN);
    }
}

/// The program of each language, and why there is none of the others: a
/// language that had no package yet does not stop the rest.
fn every_wanted(
    languages: &[Language],
    version: Option<&str>,
    tags: &[&str],
    show: &dyn Fn(&str) -> Result<String, String>,
) -> (Vec<Wanted>, Vec<String>) {
    let (mut found, mut missing) = (Vec::new(), Vec::new());
    for language in languages {
        match wanted(*language, version, tags, show) {
            Ok(wanted) => found.push(wanted),
            Err(why) => missing.push(why),
        }
    }
    (found, missing)
}

/// The program of a language at `version`: that of the newest tag of its
/// package that is not above it, because not every package has every number.
/// `show` gives a file of a tag, `TAG:FILE`.
fn wanted(
    language: Language,
    version: Option<&str>,
    tags: &[&str],
    show: &dyn Fn(&str) -> Result<String, String>,
) -> Result<Wanted, String> {
    let core = package(language.key());
    let tag = newest(tags, core.tag_prefix, version).ok_or_else(|| {
        format!(
            "{}: no package up to {}; leave it out with --languages",
            language.key(),
            version.unwrap_or("today, in the tags of this clone (`git fetch --tags`)")
        )
    })?;
    let at = |package: &'static Package| package.version_in(|file| show(&format!("{tag}:{file}")));
    let agility = package(&format!("{}-agility", language.key()));
    let library = match language {
        Language::Rust => core,
        _ => package("c"),
    };
    Ok(Wanted {
        language,
        packages: [(core, at(core)?), (agility, at(agility)?)],
        library: at(library)?,
        tag,
    })
}

fn package(name: &str) -> &'static Package {
    let found = PACKAGES.iter().find(|package| package.name == name);
    found.expect("every language has both packages")
}

/// The tag of the highest version after `prefix`, up to `limit`.
fn newest(tags: &[&str], prefix: &str, limit: Option<&str>) -> Option<String> {
    let limit = limit.and_then(release::numbers);
    let versions = tags.iter().filter_map(|tag| {
        let version = tag
            .strip_prefix(prefix)
            .filter(|v| release::is_version(v))?;
        Some((release::numbers(version)?, *tag))
    });
    versions
        .filter(|(numbers, _)| limit.is_none_or(|limit| *numbers <= limit))
        .max()
        .map(|(_, tag)| tag.to_string())
}

impl Wanted {
    fn library(&self) -> Library {
        let [(_, core), (_, agility)] = &self.packages;
        Library {
            with: format!(
                "the published packages of {}, {core} and {agility} of crypto-agility; the program is that of `{}`",
                registry(self.packages[0].0.name).map_or("the releases of GitHub", |r| r.name),
                self.tag
            ),
            version: Some(self.library.clone()),
        }
    }
}

// --- What is published ---------------------------------------------------------

/// Where the versions of a package are listed.
struct Registry {
    name: &'static str,
    /// The name of the package there.
    package: String,
    url: String,
    /// What is before each version in the answer.
    before: String,
}

/// None for what is a file of a release of GitHub.
fn registry(package: &str) -> Option<Registry> {
    let language = package.strip_suffix("-agility");
    let suffix = if language.is_some() { "-agility" } else { "" };
    let name = format!("kmipkit{suffix}");
    let (registry, package, url, before) = match language.unwrap_or(package) {
        "rust" => (
            "crates.io",
            name.clone(),
            format!("https://index.crates.io/km/ip/{name}"),
            "\"vers\":\"".to_string(),
        ),
        "java" => (
            "Maven Central",
            name.clone(),
            format!("https://repo1.maven.org/maven2/io/github/kmipkit/{name}/maven-metadata.xml"),
            "<version>".to_string(),
        ),
        "csharp" => {
            let name = if suffix.is_empty() {
                "KmipKit"
            } else {
                "KmipKit.Agility"
            };
            let lower = name.to_lowercase();
            (
                "NuGet",
                name.to_string(),
                format!("https://api.nuget.org/v3-flatcontainer/{lower}/index.json"),
                "\"".to_string(),
            )
        }
        "python" => (
            "PyPI",
            name.clone(),
            format!("https://pypi.org/simple/{name}/"),
            format!(">{}-", name.replace('-', "_")),
        ),
        // The proxy writes a capital letter as `!` and the small one.
        "go" => (
            "the Go proxy",
            format!("bindings/go{suffix}"),
            format!(
                "https://proxy.golang.org/github.com/garaguv/!k!m!i!p!kit/bindings/go{suffix}/@v/list"
            ),
            "v".to_string(),
        ),
        "node" => (
            "npm",
            name.clone(),
            format!("https://registry.npmjs.org/{name}"),
            "\"version\":\"".to_string(),
        ),
        _ => return None,
    };
    Some(Registry {
        name: registry,
        package,
        url,
        before,
    })
}

/// The versions in what a registry answered.
fn versions<'a>(answer: &'a str, before: &str) -> Vec<&'a str> {
    let after = answer.split(before).skip(1);
    after
        .filter_map(|rest| {
            let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.');
            // `kmipkit-1.3.0.tar.gz`: the point is of the name of the file.
            let version = rest[..end.unwrap_or(rest.len())].trim_end_matches('.');
            release::is_version(version).then_some(version)
        })
        .collect()
}

/// What the program needs and nobody can download yet, said one by one.
fn lacks(wanted: &Wanted, tags: &[&str]) -> Vec<String> {
    let mut lacks = Vec::new();
    for (package, version) in &wanted.packages {
        let Some(registry) = registry(package.name) else {
            if let Err(why) = asset(package, version, &file_of(package.name, version), tags) {
                lacks.push(why);
            }
            continue;
        };
        let name = registry.name;
        let needs = format!("its program needs {} {version}, and", registry.package);
        match download(&registry.url) {
            Err(why) => lacks.push(format!("{needs} {name} does not say what it has: {why}")),
            Ok(answer) => {
                let there = versions(&String::from_utf8_lossy(&answer), &registry.before)
                    .into_iter()
                    .map(String::from)
                    .collect::<Vec<_>>();
                if !there.contains(version) {
                    let newest = there.iter().max_by_key(|v| release::numbers(v));
                    lacks.push(format!(
                        "{needs} the newest of {name} is {}",
                        newest.map_or("none", String::as_str)
                    ));
                }
            }
        }
    }
    lacks
}

/// The archive of a package that has no registry, for this machine.
fn file_of(package: &str, version: &str) -> String {
    let system = match env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        _ => "linux",
    };
    let machine = match (system, env::consts::ARCH) {
        ("macos", "aarch64") => "arm64",
        (_, machine) => machine,
    };
    match package {
        "c" => format!("kmipkit_c-{version}-{system}-{machine}.tar.gz"),
        "c-agility" => format!("kmipkit_agility_c-{version}-{system}-{machine}.tar.gz"),
        "cpp" => format!("kmipkit-cpp-{version}.tar.gz"),
        _ => format!("kmipkit-agility-cpp-{version}.tar.gz"),
    }
}

/// The URL of a file of a package in the release of GitHub that has it: its own
/// up to 1.3.0, and later one of KMIPKit, whose number may be a higher one.
fn asset(package: &Package, version: &str, file: &str, tags: &[&str]) -> Result<String, String> {
    let alone = release::numbers(version) <= release::numbers(release::last_alone(package.name));
    let releases = if alone {
        vec![package.tag(version)]
    } else {
        let mut later: Vec<_> = tags
            .iter()
            .filter_map(|tag| Some((release::numbers(tag.strip_prefix('v')?)?, tag.to_string())))
            .filter(|(numbers, _)| Some(*numbers) >= release::numbers(version))
            .collect();
        later.sort();
        later.into_iter().map(|(_, tag)| tag).collect()
    };
    let urls = releases
        .iter()
        .map(|tag| format!("{DOWNLOADS}/{tag}/{file}"));
    urls.into_iter()
        .find(|url| curl(&["--head"], url).is_ok())
        .ok_or_else(|| format!("its program needs {file}, and no release of GitHub has it"))
}

pub(crate) fn download(url: &str) -> Result<Vec<u8>, String> {
    curl(&[], url)
}

fn curl(options: &[&str], url: &str) -> Result<Vec<u8>, String> {
    let output = Command::new("curl")
        .args(["--fail", "--silent", "--show-error", "--location"])
        .args(["--proto", "=https", "--retry", "3", "--max-time", "300"])
        .args(options)
        .arg(url)
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// Unpacks the archive of a package in `directory`, checked against the
/// checksums of its release.
fn unpack(
    package: &'static Package,
    version: &str,
    tags: &[&str],
    directory: &Path,
) -> Result<(), String> {
    let file = file_of(package.name, version);
    let url = asset(package, version, &file, tags)?;
    let release = url.strip_suffix(&file).expect("it ends with the file");
    let sums = if release.ends_with(&format!("/{}/", package.tag(version))) {
        "SHA256SUMS".to_string()
    } else {
        release::sums_file(package.name, version)
    };
    let sums = download(&format!("{release}{sums}"))?;
    let bytes = download(&url)?;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let listed = String::from_utf8_lossy(&sums).lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some(&digest)
            && words.next().map(|name| name.trim_start_matches('*')) == Some(&file)
    });
    if !listed {
        return Err(format!(
            "{file}: not the file of the checksums of its release"
        ));
    }
    fs::create_dir_all(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    let archive = directory.join(&file);
    fs::write(&archive, bytes).map_err(|e| format!("{}: {e}", archive.display()))?;
    build(
        Command::new("tar")
            .arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(directory)
            .arg("--strip-components=1"),
    )
}

// --- Building ------------------------------------------------------------------

/// Where the programs are built: in the cache of the user, out of any clone.
fn work() -> Result<PathBuf, String> {
    let cache = env::var_os("XDG_CACHE_HOME")
        .or_else(|| env::var_os("LocalAppData"))
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".cache")))
        .ok_or("no home directory to build the programs in: set XDG_CACHE_HOME")?;
    Ok(cache.join("kmipkit-verify"))
}

pub(crate) fn git(root: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(arguments)
        .current_dir(root)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git {}: {}", arguments.join(" "), said.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// What `git archive` is asked for of a tag, whose files `git ls-tree -r` lists.
fn selected(language: Language, tag: &str, listed: &str) -> Result<Vec<&'static str>, String> {
    // `100644 blob 5f3a0c...`, a tab, and the path.
    let files: Vec<(&str, &Path)> = listed
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(kind, file)| (kind, Path::new(file)))
        .collect();
    // The older tags have not all. With none, `git archive` would take the whole tag.
    let mut folders = COPIED.to_vec();
    folders.retain(|folder| files.iter().any(|(_, file)| file.starts_with(folder)));
    if !folders.contains(&"verifications") {
        return Err(format!(
            "{tag} has no verifications/, where the programs are"
        ));
    }
    let all = language == Language::Rust;
    let taken = |file: &Path| all || folders.iter().any(|folder| file.starts_with(folder));
    let link = |(kind, file): &&(&str, &Path)| kind.starts_with("120000") && taken(file);
    if let Some((_, link)) = files.iter().find(link) {
        return Err(format!(
            "{tag}: {} is a symbolic link, and could lead out of the copy",
            link.display()
        ));
    }
    Ok(if all {
        [&["."][..], &NOT_IN_RUST].concat()
    } else {
        folders
    })
}

/// Whether a `Cargo.toml` has a dependency, by its key: a comment may name it too.
fn depends_on(manifest: &str, package: &str) -> bool {
    manifest.lines().any(|line| {
        let key = line.split_once('=').map(|(key, _)| key.trim());
        key == Some(package) || line.trim() == format!("[dependencies.{package}]")
    })
}

/// Copies the program out of the repository, puts the published packages in
/// place of the sources, builds it, and says how it is run.
fn program(
    root: &Path,
    wanted: &Wanted,
    tags: &[&str],
    directory: &Path,
) -> Result<Command, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", directory.display());
    if directory.exists() {
        fs::remove_dir_all(directory).map_err(failed)?;
    }
    fs::create_dir_all(directory).map_err(failed)?;
    let archive = directory.join("program.tar");
    let listed = git(root, &["ls-tree", "-r", &wanted.tag])?;
    let paths = selected(wanted.language, &wanted.tag, &listed)?;
    build(
        Command::new("git")
            .current_dir(root)
            .args(["archive", "--output"])
            .arg(&archive)
            .args([&wanted.tag, "--"])
            .args(paths),
    )?;
    build(
        Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(directory),
    )?;

    let [(core, version), (agility, agility_version)] = &wanted.packages;
    // Releases before the reorganisation keep each program directly under verifications.
    let runners = if directory.join("verifications/runners").is_dir() {
        "verifications/runners"
    } else {
        "verifications"
    };
    let project = directory.join(runners).join(wanted.language.key());
    // A command in the folder of the program, with no library of the machine named.
    let command = |program: PathBuf| {
        let mut command = Command::new(program);
        command
            .current_dir(&project)
            .env_remove("KMIPKIT_LIBRARY")
            .env_remove("KMIPKIT_AGILITY_LIBRARY")
            // It goes before the path that a program has written in it.
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("DYLD_LIBRARY_PATH");
        command
    };
    let mut run = match wanted.language {
        Language::Rust => {
            alone_in_its_workspace(&directory.join("Cargo.toml"), runners)?;
            let cargo = || command(tool("CARGO", "cargo"));
            build(
                cargo()
                    .args(["add", "--package", "kmipkit-verify"])
                    .arg(format!("kmipkit@={version}"))
                    .arg(format!("kmipkit-agility@={agility_version}")),
            )?;
            let manifest = fs::read_to_string(project.join("Cargo.toml")).map_err(failed)?;
            for package in WITH_THE_LIBRARY {
                if depends_on(&manifest, package) {
                    build(
                        cargo()
                            .args(["add", "--package", package])
                            .arg(format!("kmipkit@={version}")),
                    )?;
                }
            }
            let target = directory.join("target");
            build(cargo().args(["build", "--target-dir"]).arg(&target))?;
            command(
                target
                    .join("debug/kmipkit-verify")
                    .with_extension(env::consts::EXE_EXTENSION),
            )
        }
        Language::C => {
            let library = directory.join("kmipkit");
            unpack(core, version, tags, &library)?;
            unpack(agility, agility_version, tags, &library)?;
            let include = library.join("include");
            build(
                command("make".into())
                    .arg(format!("KMIPKIT_INC={}", include.display()))
                    .arg(format!("AGILITY_INC={}", include.display()))
                    .arg(format!("KMIPKIT_LIB={}", library.join("lib").display())),
            )?;
            command(project.join("kmipkit-verify-c"))
        }
        Language::Java => {
            build(
                command(tool("MVN", "mvn"))
                    .args(["-q", "-B", "package"])
                    .arg(format!(
                        "-Dmaven.repo.local={}",
                        directory.join("repository").display()
                    )),
            )?;
            let java = env::var_os("JAVA_HOME").map_or_else(
                || PathBuf::from("java"),
                |home| PathBuf::from(home).join("bin/java"),
            );
            let mut java = command(java);
            java.arg("-jar")
                .arg(project.join("target/kmipkit-verify.jar"));
            java
        }
        Language::CSharp => {
            let packages = directory.join("packages");
            let dotnet = |arguments: &[&str]| {
                let mut dotnet = command(tool("DOTNET", "dotnet"));
                dotnet
                    .current_dir(project.join("KmipKit.Verify"))
                    .env("NUGET_PACKAGES", &packages)
                    .args(arguments);
                dotnet
            };
            let bindings = if runners == "verifications" {
                "../../../bindings"
            } else {
                "../../../../bindings"
            };
            build(&mut dotnet(&[
                "remove",
                "reference",
                &format!("{bindings}/csharp/src/KmipKit/KmipKit.csproj"),
                &format!("{bindings}/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj"),
            ]))?;
            for (name, version) in [("KmipKit", version), ("KmipKit.Agility", agility_version)] {
                build(&mut dotnet(&["add", "package", name, "--version", version]))?;
            }
            build(&mut dotnet(&["build", "-nologo"]))?;
            let mut run = dotnet(&[]);
            run.arg(project.join("KmipKit.Verify/bin/Debug/net10.0/KmipKit.Verify.dll"));
            run
        }
        Language::Cpp => {
            unpack(core, version, tags, &directory.join("bindings/cpp"))?;
            unpack(
                agility,
                agility_version,
                tags,
                &directory.join("bindings/cpp-agility"),
            )?;
            let output = directory.join("build");
            let cmake = || command(tool("CMAKE", "cmake"));
            build(
                cmake()
                    .args(["-S", ".", "-DKMIPKIT_AGILITY_CPP_FETCH_C=ON", "-B"])
                    .arg(&output),
            )?;
            build(
                cmake()
                    .arg("--build")
                    .arg(&output)
                    .args(["--parallel", &jobs()]),
            )?;
            command(output.join("kmipkit-verify-cpp"))
        }
        Language::Python => {
            let venv = directory.join("venv");
            let uv = || command(tool("UV", "uv"));
            build(uv().args(["venv", "--no-config"]).arg(&venv))?;
            let install = || {
                let mut install = uv();
                install
                    .args(["pip", "install", "--no-config", "--no-sources"])
                    .args(["--only-binary", ":all:", "--python"])
                    .arg(&venv);
                install
            };
            build(install().args(["--require-hashes", "-r", "requirements.txt"]))?;
            build(
                install()
                    .arg(format!("kmipkit=={version}"))
                    .arg(format!("kmipkit-agility=={agility_version}")),
            )?;
            let mut python = command(venv.join(if cfg!(windows) {
                "Scripts/python.exe"
            } else {
                "bin/python"
            }));
            python
                .env("PYTHONPATH", project.join("src"))
                .args(["-m", "kmipkit_verify"]);
            python
        }
        Language::Go => {
            let go = || command(tool("GO", "go"));
            build(
                go().args(["mod", "edit"])
                    .arg(format!("-dropreplace={GO}/go"))
                    .arg(format!("-dropreplace={GO}/go-agility"))
                    .arg(format!("-require={GO}/go@v{version}"))
                    .arg(format!("-require={GO}/go-agility@v{agility_version}")),
            )?;
            build(go().args(["mod", "tidy"]))?;
            // It writes what a shell has to set: the C libraries are in none of the modules.
            build(
                command("sh".into())
                    .env("GO", tool("GO", "go"))
                    .env("LIBRARY", format!("{GO}/go/cmd/kmipkit-library@v{version}"))
                    .env("DIRECTORY", directory.join("kmipkit"))
                    .arg("-ec")
                    .arg(
                        "set=$(\"$GO\" run \"$LIBRARY\" -agility -dir \"$DIRECTORY\")\n\
                         eval \"$set\"\n\
                         \"$GO\" build -o kmipkit-verify-go .",
                    ),
            )?;
            command(project.join("kmipkit-verify-go"))
        }
        Language::Node => {
            build(
                command(tool("NPM", if cfg!(windows) { "npm.cmd" } else { "npm" }))
                    .args(["install", "--save-exact", "--omit=dev", "--ignore-scripts"])
                    .args(["--no-audit", "--no-fund"])
                    .arg(format!("kmipkit@{version}"))
                    .arg(format!("kmipkit-agility@{agility_version}")),
            )?;
            let mut node = command(tool("NODE", "node"));
            node.arg(project.join("src/main.ts"));
            node
        }
    };
    // The files its options name are from where the command was given.
    run.current_dir(env::current_dir().map_err(failed)?);
    Ok(run)
}

/// Leaves the program of Rust as the only crate of the workspace: the others
/// are there without their sources.
fn alone_in_its_workspace(manifest: &Path, runners: &str) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", manifest.display());
    let text = fs::read_to_string(manifest).map_err(failed)?;
    let alone = text.split_once("members = [").and_then(|(before, rest)| {
        let (_, after) = rest.split_once(']')?;
        Some(format!("{before}members = [\"{runners}/rust\"]{after}"))
    });
    let alone = alone.ok_or_else(|| format!("{}: no `members`", manifest.display()))?;
    fs::write(manifest, alone).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_tag_up_to_a_version() {
        let tags = [
            "java-v1.4.0",
            "java-v1.10.0",
            "java-v1.4.2",
            "java-agility-v1.9.0",
            "java-v1.4.10-rc",
        ];
        let newest = |limit| newest(&tags, "java-v", limit);
        assert_eq!(newest(None).as_deref(), Some("java-v1.10.0"));
        assert_eq!(newest(Some("1.4.1")).as_deref(), Some("java-v1.4.0"));
        assert_eq!(newest(Some("1.4.2")).as_deref(), Some("java-v1.4.2"));
        assert_eq!(newest(Some("1.3.9")), None);
    }

    #[test]
    fn the_versions_in_the_answer_of_each_registry() {
        let of = |package, answer| {
            let registry = registry(package).unwrap();
            versions(answer, &registry.before)
        };
        assert_eq!(
            of(
                "rust",
                r#"{"name":"kmipkit","vers":"1.2.0","deps":[{"name":"log","req":"^0.4.1"}]}"#
            ),
            ["1.2.0"]
        );
        assert_eq!(
            of("java", "<latest>1.3.0</latest><version>1.1.1</version>"),
            ["1.1.1"]
        );
        assert_eq!(
            of("csharp", "{\"versions\":[\"1.0.0\", \"1.3.0\"]}"),
            ["1.0.0", "1.3.0"]
        );
        assert_eq!(
            of(
                "python-agility",
                ">kmipkit_agility-1.3.0-py3-none-any.whl</a> <a>kmipkit_agility-1.3.0.tar.gz</a>"
            ),
            ["1.3.0", "1.3.0"]
        );
        assert_eq!(of("go", "v1.0.0\nv1.2.0\n"), ["1.0.0", "1.2.0"]);
        assert_eq!(
            of(
                "node",
                r#"{"version":"0.0.0-stage"},{"version":"1.3.0","_id":"kmipkit@1.3.0"}"#
            ),
            ["0.0.0", "1.3.0"]
        );
    }

    #[test]
    fn every_language_has_its_two_packages() {
        for language in Language::ALL {
            let names = [
                language.key().to_string(),
                format!("{}-agility", language.key()),
            ];
            for name in names {
                let files = matches!(language, Language::C | Language::Cpp);
                assert_eq!(registry(package(&name).name).is_none(), files, "{name}");
            }
        }
    }

    /// The paths of a text that go up from its folder, seen from the root of the repository.
    fn paths_up(file: &Path, text: &str) -> Vec<String> {
        let folder: Vec<_> = file.parent().unwrap().iter().collect();
        let mut paths = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("../") {
            rest = &rest[start..];
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && !"./_-".contains(c));
            let (path, after) = rest.split_at(end.unwrap_or(rest.len()));
            let up = path.split('/').take_while(|part| *part == "..").count();
            if let Some(left) = folder.len().checked_sub(up) {
                let above = folder[..left].iter().map(|part| part.to_str().unwrap());
                let below = path.split('/').skip(up).filter(|part| !part.is_empty());
                paths.push(above.chain(below).collect::<Vec<_>>().join("/"));
            }
            rest = after;
        }
        paths
    }

    #[test]
    fn what_the_programs_read_is_copied() {
        // The published packages are put in the place of these.
        const LIBRARY: [&str; 9] = [
            "bindings/cpp-agility",
            "bindings/csharp/src",
            "bindings/csharp-agility/src",
            "bindings/go",
            "bindings/go-agility",
            "bindings/node",
            "bindings/node-agility",
            "bindings/python",
            "bindings/python-agility",
        ];
        let root = crate::repo_root();
        let tracked = git(&root, &["ls-files"]).unwrap();
        let files = tracked.lines().map(Path::new);
        let mut outside = 0;
        for file in files
            .clone()
            .filter(|file| file.starts_with("verifications"))
        {
            // The copy of Rust is of the whole repository, and a page is not read.
            if file.starts_with("verifications/runners/rust")
                || file.extension().is_some_and(|e| e == "md")
            {
                continue;
            }
            let Ok(text) = fs::read_to_string(root.join(file)) else {
                continue; // not a text
            };
            for path in paths_up(file, &text) {
                let of_the_library = LIBRARY.iter().any(|library| {
                    path == *library
                        || library.ends_with("/src") && Path::new(&path).starts_with(library)
                });
                // Not the repository itself, nor what a build leaves, nor the programs.
                let no_file = path.is_empty()
                    || ["target", "verifications"]
                        .iter()
                        .any(|folder| Path::new(&path).starts_with(folder));
                if no_file || of_the_library {
                    continue;
                }
                outside += 1;
                assert!(
                    files.clone().any(|file| file.starts_with(&path)),
                    "{} reads {path}, which the repository does not have",
                    file.display()
                );
                assert!(
                    COPIED
                        .iter()
                        .any(|copied| Path::new(&path).starts_with(copied)),
                    "{} reads {path}, which `verify --published` does not copy: add it to COPIED",
                    file.display()
                );
            }
        }
        assert!(
            outside > 4,
            "the programs read more than {outside} files of the repository"
        );
    }

    #[test]
    fn what_the_program_of_rust_uses_gets_the_published_library() {
        let crates = crate::repo_root().join("crates");
        let by_path = |manifest: PathBuf| -> Vec<String> {
            let text = fs::read_to_string(manifest).unwrap();
            let paths = text.lines().filter_map(|line| line.split_once("path = \""));
            let folders = paths.map(|(_, rest)| rest.split_once('"').unwrap().0);
            folders
                .map(|folder| folder.rsplit('/').next().unwrap().to_string())
                .collect()
        };
        let library = ["kmipkit", "kmipkit-agility"];
        let program = crates.join("../verifications/runners/rust/Cargo.toml");
        let manifest = fs::read_to_string(&program).unwrap();
        for package in WITH_THE_LIBRARY {
            assert!(depends_on(&manifest, package), "{package}");
        }
        let used = by_path(program);
        assert!(
            library.iter().all(|name| used.iter().any(|u| u == name)),
            "{used:?}"
        );
        for name in used.iter().filter(|name| !library.contains(&name.as_str())) {
            assert!(
                WITH_THE_LIBRARY.contains(&name.as_str()),
                "the program of Rust uses {name}, whose library `verify --published` leaves out: \
                 add it to WITH_THE_LIBRARY"
            );
            // The command gives it that crate and no other.
            assert_eq!(
                by_path(crates.join(name).join("Cargo.toml")),
                ["kmipkit"],
                "{name}"
            );
        }
    }

    #[test]
    fn a_dependency_is_a_key_of_the_manifest() {
        let player = WITH_THE_LIBRARY[0];
        // Of rust-v1.4.0, which has not the player, with a comment that names it.
        let old = "[dependencies]\n# Not kmipkit-oasis-player = yet.\n\
                   kmipkit = { path = \"../../crates/kmipkit\", features = [\"profile-files\"] }\n\
                   log = \"0.4\"\n";
        assert!(!depends_on(old, player));
        // Of rust-v1.5.0.
        let new = format!(
            "{old}# The suite `oasis`.\n{player} = {{ path = \"../../crates/{player}\" }}\n"
        );
        assert!(depends_on(&new, player));
        assert!(depends_on(
            &format!("{old}[dependencies.{player}]\npath = \"x\"\n"),
            player
        ));
    }

    #[test]
    fn a_copy_has_the_programs_and_no_link() {
        let tree = |files: &[&str]| -> String {
            files
                .iter()
                .map(|file| format!("100644 blob 5f3a\t{file}\n"))
                .collect()
        };
        let program = "verifications/runners/c/main.c";
        let new = tree(&[
            "Cargo.toml",
            program,
            "tests/common/cases.txt",
            "crates/kmipkit-ffi/examples/a.h",
        ]);
        let of = |language, listed: &str| selected(language, "c-v1.5.0", listed);
        assert_eq!(
            of(Language::C, &new).unwrap(),
            [
                "verifications",
                "tests/common",
                "crates/kmipkit-ffi/examples"
            ]
        );
        // As of 1.4.0: `git archive` stops at a folder that the tag has not.
        let old = tree(&["Cargo.toml", program, "tests/vectors/a.json"]);
        assert_eq!(of(Language::C, &old).unwrap(), ["verifications"]);
        let rust = of(Language::Rust, &old).unwrap();
        assert_eq!(rust, [&["."][..], &NOT_IN_RUST].concat());
        // With no path at all it would copy the library too.
        for none in [
            "",
            &tree(&["Cargo.toml", "tests/common/cases.txt", "verifications.md"]),
        ] {
            assert!(
                of(Language::C, none)
                    .unwrap_err()
                    .contains("no verifications/")
            );
        }
        let link = format!("{new}120000 blob 5f3a\ttests/common/more.txt\n");
        assert!(
            of(Language::C, &link)
                .unwrap_err()
                .contains("tests/common/more.txt is a symbolic link")
        );
        // One that is not copied harms nobody, but that of Rust has the whole tag.
        let elsewhere = format!("{new}120000 blob 5f3a\tides/a\n");
        assert!(of(Language::C, &elsewhere).is_ok());
        assert!(of(Language::Rust, &elsewhere).is_err());
    }

    #[test]
    fn a_language_without_a_package_does_not_stop_the_others() {
        let tags = ["rust-v1.2.0", "rust-v1.3.0", "node-v1.3.0"];
        let show = |_: &str| Ok("[package]\nversion = \"1.2.0\"\n".to_string());
        let languages = [Language::Node, Language::Rust];
        let (found, missing) = every_wanted(&languages, Some("1.2.0"), &tags, &show);
        let found: Vec<&str> = found.iter().map(|wanted| wanted.tag.as_str()).collect();
        assert_eq!(found, ["rust-v1.2.0"]);
        assert_eq!(missing.len(), 1);
        assert!(
            missing[0].starts_with("node: no package up to 1.2.0"),
            "{missing:?}"
        );
    }

    #[test]
    fn only_the_program_is_left_in_the_workspace() {
        let file = env::temp_dir().join(format!("kmipkit-members-{}", std::process::id()));
        fs::write(
            &file,
            "[workspace]\nmembers = [\n    \"a\",\n]\nresolver = \"3\"\n",
        )
        .unwrap();
        alone_in_its_workspace(&file, "verifications/runners").unwrap();
        let text = fs::read_to_string(&file).unwrap();
        fs::remove_file(&file).unwrap();
        assert_eq!(
            text,
            "[workspace]\nmembers = [\"verifications/runners/rust\"]\nresolver = \"3\"\n"
        );
    }
}
