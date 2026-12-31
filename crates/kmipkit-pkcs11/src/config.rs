//! The configuration: the file of the command line `kmipkit`
//! (docs/cli.md#the-configuration-file), each server of which is a token.

/// What reads that file and makes a client of a server of it: the source of the
/// command line, so that both take the same file.
#[path = "../../kmipkit-cli/src/server.rs"]
#[allow(dead_code)]
mod server;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use cryptoki_sys::CKR_GENERAL_ERROR;
use kmipkit::Secret;
use kmipkit::client::{ClientBuilder, Retry};
use kmipkit::logging::privileged;
use kmipkit::protocol::credential::Credential;
use kmipkit::spec::Operation;
use kmipkit::transport::tls::DEFAULT_EXCHANGE_TIMEOUT;

use crate::memory::Rv;

/// The connections of a token, if its `pool` does not say.
const POOL: usize = 8;

/// How long a search may take, if its `find-timeout` does not say: a day. The most
/// that a token holds (`token.rs`) is some 850,000 pairs of EC keys, read with four
/// million requests: 70 minutes at a millisecond each, and 23 hours at 20.
pub const FIND: Duration = Duration::from_secs(24 * 60 * 60);

/// A server of the file.
#[derive(Clone)]
pub struct Server {
    pub name: String,
    /// The client, with its files read, and its password if it is known.
    pub builder: ClientBuilder,
    /// The user whose password is the PIN, because no file has it.
    pub asks_for: Option<String>,
    /// The most connections.
    pub pool: usize,
    /// How long a search may take, with all its requests.
    pub find_timeout: Duration,
    /// How long one request may take, as `builder` has it.
    pub exchange_timeout: Duration,
    /// For how long the token remembers which objects have a label; `None`: it
    /// asks each time.
    pub remember_labels: Option<Duration>,
    /// What tells two servers apart, for the serial number of the token.
    pub address: String,
}

/// Reads the file `KMIP_CONFIG` names, or that of the user. The server
/// `default` is the first one, and the others follow by name.
pub fn read() -> Rv<Vec<Server>> {
    load().map_err(|why| {
        log::error!("the configuration cannot be used: {why}");
        CKR_GENERAL_ERROR
    })
}

fn load() -> Result<Vec<Server>, String> {
    if privileged() {
        return Err(
            "the program runs with more rights than who started it, whose environment is not to be trusted"
                .into(),
        );
    }
    let path = server::variable("KMIP_CONFIG")
        .map(PathBuf::from)
        .or_else(server::default_config)
        .ok_or("KMIP_CONFIG names no file")?;
    let text = std::fs::read_to_string(&path)
        .map_err(|why| format!("{}: {why} (KMIP_CONFIG names the file)", path.display()))?;
    let at = |why: String| format!("{}: {why}", path.display());
    let (default, servers) = server::read_config(&text).map_err(at)?;
    if servers.is_empty() {
        return Err(at("it has no servers".into()));
    }
    // To go on with another would be to use the keys of another KMS.
    if let Some(name) = (default.as_ref()).filter(|name| !servers.contains_key(*name)) {
        return Err(at(format!(
            "default names {name}, which is not a server of it"
        )));
    }
    let mut all = Vec::new();
    for (name, settings) in &servers {
        let one = one(name, settings).map_err(|why| at(format!("server {name}: {why}")))?;
        match default.as_ref() == Some(name) {
            true => all.insert(0, one),
            false => all.push(one),
        }
    }
    Ok(all)
}

fn one(name: &str, settings: &BTreeMap<String, String>) -> Result<Server, String> {
    let get = |setting: &str| settings.get(setting).map(|value| server::expand(value));
    let told = |problem: server::Problem| match problem.hint {
        Some(hint) => format!("{} ({hint})", problem.message),
        None => problem.message,
    };
    let pool = match get("pool") {
        None => POOL,
        Some(text) => (text.parse().ok())
            .filter(|pool| *pool > 0)
            .ok_or_else(|| format!("pool {text}: a number, 1 or more"))?,
    };
    let seconds = |name: &str| server::seconds("", name, get).map_err(told);
    let secret = |name: &str| server::secret("", name, get);
    let host = get("host").ok_or("it has no host")?;
    let insecure = get("insecure").is_some_and(|value| value == "true");
    if insecure {
        log::warn!("the certificate of {name} is NOT verified: insecure is true");
    }
    // A signature, or a message encrypted, twice does no harm, and the program
    // that waits for it does not know what a connection is.
    let again = match server::retry("", get).map_err(told)? {
        Some(never) if never == Retry::never() => never,
        again => again.unwrap_or_default().also([
            Operation::Sign,
            Operation::Encrypt,
            Operation::Decrypt,
        ]),
    };
    let written = |name: &str| match get(name) {
        Some(value) => format!("{name} {value}"),
        None => name.into(),
    };
    let mut builder = server::builder(&host, "", insecure, true, written, get, secret)
        .map_err(told)?
        .retry(again);
    if let Some(wait) = seconds("pool-wait")? {
        builder = builder.pool_wait(Some(wait));
    }
    // The port that is used, so that to write the usual one changes no token.
    let port = server::port("", get).map_err(told)?;
    let mut asks_for = get("username");
    if asks_for.is_none() && get("password-file").is_some() {
        return Err("password-file needs username".into());
    }
    if let Some(username) = &asks_for
        && let Some(password) = secret("password").map_err(told)?
    {
        builder = builder.credential_first(user(username, &password));
        asks_for = None;
    }
    Ok(Server {
        name: name.into(),
        builder,
        asks_for,
        pool,
        find_timeout: seconds("find-timeout")?.unwrap_or(FIND),
        exchange_timeout: seconds("exchange-timeout")?.unwrap_or(DEFAULT_EXCHANGE_TIMEOUT),
        remember_labels: seconds("remember-labels")?,
        address: format!("{host}:{port}"),
    })
}

/// The credential of a user.
pub fn user(username: &str, password: &str) -> Credential {
    Credential::UsernameAndPassword {
        username: username.into(),
        password: Some(Secret::from(password)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_search_has_a_day_or_what_the_file_says() {
        let of = |settings: &[(&str, &str)]| {
            let settings = [("host", "localhost")].iter().chain(settings);
            let settings = settings.map(|(name, value)| (name.to_string(), value.to_string()));
            let server = one("default", &settings.collect()).map_err(drop)?;
            Ok((
                server.find_timeout.as_secs(),
                server.exchange_timeout.as_secs(),
            ))
        };
        assert_eq!(of(&[]), Ok((86_400, 120)));
        let both = [("find-timeout", "172800"), ("exchange-timeout", "3")];
        assert_eq!(of(&both), Ok((172_800, 3)));
        assert_eq!(of(&[("find-timeout", "0")]), Err(()));
    }

    #[test]
    fn a_thread_waits_for_a_connection_as_the_library_does_or_as_the_file_says() {
        for (given, wait) in [(None, "None"), (Some("5"), "Some(Some(5s))")] {
            let given = given.map(|given| ("pool-wait".to_string(), given.to_string()));
            let settings = [("host".to_string(), "localhost".to_string())];
            let server = one("default", &settings.into_iter().chain(given).collect()).unwrap();
            let shown = format!("{:?}", server.builder);
            assert!(shown.contains(&format!("pool_wait: {wait}")), "{shown}");
        }
    }
}
