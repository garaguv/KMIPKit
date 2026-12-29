//! The configuration: the file of the command line `kmipkit`
//! (docs/cli.md#the-configuration-file), each server of which is a token.

/// What reads that file and makes a client of a server of it: the source of the
/// command line, so that both take the same file.
#[path = "../../kmipkit-cli/src/server.rs"]
#[allow(dead_code)]
mod server;
pub use server::every_page;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use cryptoki_sys::CKR_GENERAL_ERROR;
use kmipkit::Secret;
use kmipkit::client::{ClientBuilder, Retry};
use kmipkit::protocol::credential::Credential;
use kmipkit::spec::Operation;

use crate::memory::Rv;
use crate::process;

/// The connections of a token, if its `pool` does not say.
const POOL: usize = 8;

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
    if process::privileged() {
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
        .retry(again)
        .pool_wait(server::seconds("", "pool-wait", get).map_err(told)?);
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
        remember_labels: server::seconds("", "remember-labels", get).map_err(told)?,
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
