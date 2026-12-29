//! `kmipkit-kubernetes operator`, `kmipkit-kubernetes csi-provider` and
//! `kmipkit-kubernetes crds` (docs/kubernetes.md).

use std::path::Path;
use std::process::ExitCode;

use kmipkit_kubernetes::bounds::Bounds;
use kmipkit_kubernetes::{api, csi, operator};

const USAGE: &str = "usage: kmipkit-kubernetes operator
       kmipkit-kubernetes csi-provider SOCKET
       kmipkit-kubernetes crds
       kmipkit-kubernetes --version";

/// `text` on one line, as the library writes its own: what a KMS or a
/// resource says cannot pass for another line of the log.
fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for c in text.chars() {
        // The line and paragraph separators of Unicode are white space.
        if c.is_control() || (c.is_whitespace() && c != ' ') {
            line.extend(c.escape_default());
        } else {
            line.push(c);
        }
    }
    line
}

/// Lines on the standard error: this program's, and the library's from the
/// level of KMIPKIT_LOG. Never those of the clients of Kubernetes, whose
/// lines can have the messages, and those the Secrets.
struct Logger(log::LevelFilter);

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        let of = |name: &str| {
            metadata
                .target()
                .strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
        };
        (of("kmipkit_kubernetes") && metadata.level() <= log::Level::Info)
            || (of("kmipkit") && metadata.level() <= self.0)
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!(
                "{} {}",
                record.level(),
                one_line(&record.args().to_string())
            );
        }
    }

    fn flush(&self) {}
}

#[tokio::main]
async fn main() -> ExitCode {
    let level = kmipkit::logging::env_level().unwrap_or(log::LevelFilter::Off);
    let set = log::set_boxed_logger(Box::new(Logger(level)));
    set.expect("the only logger of the program");
    log::set_max_level(level.max(log::LevelFilter::Info));

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["crds"] => print!("{}", api::crds()),
        ["--version"] => println!("kmipkit-kubernetes {}", env!("CARGO_PKG_VERSION")),
        ["operator"] | ["csi-provider", _] => {
            let bounds = match Bounds::read(|name| {
                std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
            }) {
                Ok(bounds) => bounds,
                Err(error) => {
                    log::error!("{error}");
                    return ExitCode::from(2);
                }
            };
            let client = match kube::Client::try_default().await {
                Ok(client) => client,
                Err(error) => {
                    log::error!("no Kubernetes API server: {error}");
                    return ExitCode::FAILURE;
                }
            };
            if let ["csi-provider", socket] = arguments[..] {
                if let Err(error) = csi::serve(client, Path::new(socket), bounds).await {
                    log::error!("{socket}: {error}");
                    return ExitCode::FAILURE;
                }
            } else {
                operator::serve(client, bounds).await;
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_line_of_the_log_is_one() {
        let said = super::one_line(
            "it was there: 1\nINFO KmipObject a/b\u{2028}\u{2029}\u{1b}[2J \u{f1}\\",
        );
        assert_eq!(
            said,
            "it was there: 1\\nINFO KmipObject a/b\\u{2028}\\u{2029}\\u{1b}[2J \u{f1}\\"
        );
    }
}
