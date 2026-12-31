//! The central server in C: it serves the policies of a folder to the
//! stores of the programs `clients.yaml` names, and the commands that
//! check, deprecate and restore them.

use std::ffi::{CString, c_char};
use std::path::Path;
use std::ptr;
use std::time::Duration;

use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsVersion;
use kmipkit_agility::{
    CentralServer, CheckAnswer, ClientReport, DEFAULT_MAX_MESSAGE_SIZE, SigningKey, Status,
};
use zeroize::Zeroizing;

use crate::options::{limits, wait};
use crate::steps::kmip_bytes;
use crate::store::optional;
use crate::{
    Failure, array_at, call, guard_value, guard_void, kmip_agility_error, kmip_agility_signing_key,
    kmip_agility_trusted_key, kmip_status, required, signers, sized, str_at, text,
};

/// What `_deprecate`, `_restore` and `_check_with_server` could not do.
const FAILED: kmip_status = 124;

/// The core's `KMIP_TLS_1_2` and `KMIP_TLS_1_3` (`kmipkit.h`).
const TLS_1_2: u32 = 12;
const TLS_1_3: u32 = 13;

/// A list of texts (`kmip_agility_strings`).
pub struct kmip_agility_strings {
    texts: Vec<CString>,
}

fn give_strings(texts: Vec<String>, out: *mut *mut kmip_agility_strings) {
    let texts = texts.into_iter().map(text).collect();
    // SAFETY: checked not null by the caller of this function.
    unsafe { *out = Box::into_raw(Box::new(kmip_agility_strings { texts })) };
}

/// How many.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_strings_count(strings: *const kmip_agility_strings) -> usize {
    guard_value(0, || {
        // SAFETY: null or a list of this library.
        unsafe { strings.as_ref() }.map_or(0, |strings| strings.texts.len())
    })
}

/// The text `index`, which lives as long as the list; null past the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_strings_at(
    strings: *const kmip_agility_strings,
    index: usize,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null or a list of this library.
        unsafe { strings.as_ref() }
            .and_then(|strings| strings.texts.get(index))
            .map_or(ptr::null(), |text| text.as_ptr())
    })
}

/// Frees the list. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_strings_free(strings: *mut kmip_agility_strings) {
    guard_void(|| {
        if !strings.is_null() {
            // SAFETY: a list this library made, not freed before.
            drop(unsafe { Box::from_raw(strings) });
        }
    })
}

// ---- the commands ----

/// Checks a folder of policies as a central server would publish it,
/// without starting anything: `mistakes` receives one line per mistake,
/// none if the folder can be published.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_validate(
    folder: *const c_char,
    clients_file: *const c_char,
    keys: *const *const kmip_agility_trusted_key,
    count: usize,
    state_folder: *const c_char,
    mistakes: *mut *mut kmip_agility_strings,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(mistakes, "mistakes")?;
        // SAFETY: the header's contract for each argument.
        let (folder, clients, keys, state) = unsafe {
            (
                str_at(folder, "folder")?,
                optional(clients_file, "clients_file")?,
                signers(keys, count)?,
                optional(state_folder, "state_folder")?,
            )
        };
        let found =
            kmipkit_agility::validate(folder, clients.map(Path::new), &keys, state.map(Path::new));
        give_strings(found, mistakes);
        Ok(())
    })
}

unsafe fn signing_at<'a>(key: *const kmip_agility_signing_key) -> Option<&'a SigningKey> {
    // SAFETY: null or a key of this library.
    unsafe { key.as_ref() }.map(|key| &key.key)
}

type Mark = fn(&Path, &str, Option<&SigningKey>) -> Result<std::path::PathBuf, String>;

unsafe fn mark(
    command: Mark,
    folder: *const c_char,
    name: *const c_char,
    signing: *const kmip_agility_signing_key,
    written: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: the header's contract for each argument.
        let (folder, name, signing) = unsafe {
            (
                str_at(folder, "folder")?,
                str_at(name, "name")?,
                signing_at(signing),
            )
        };
        let path =
            command(Path::new(folder), name, signing).map_err(|why| Failure::new(FAILED, why))?;
        if !written.is_null() {
            // SAFETY: not null; the caller's pointer.
            unsafe { *written = text(path.display().to_string()).into_raw() };
        }
        Ok(())
    })
}

/// Deprecates the policy `name` of `folder`: a new version of its file,
/// `deprecated: true` and its serial raised by one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_deprecate(
    folder: *const c_char,
    name: *const c_char,
    signing: *const kmip_agility_signing_key,
    written: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    // SAFETY: the header's contract, passed on.
    unsafe {
        mark(
            |folder, name, signing| kmipkit_agility::deprecate(folder, name, signing),
            folder,
            name,
            signing,
            written,
            error,
        )
    }
}

/// Restores the deprecated policy `name` of `folder`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_restore(
    folder: *const c_char,
    name: *const c_char,
    signing: *const kmip_agility_signing_key,
    written: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    // SAFETY: the header's contract, passed on.
    unsafe {
        mark(
            |folder, name, signing| kmipkit_agility::restore(folder, name, signing),
            folder,
            name,
            signing,
            written,
            error,
        )
    }
}

/// `answers` as a JSON array in `json`, checked not null by the caller of
/// this function.
fn give_answers(answers: &[CheckAnswer], json: *mut *mut c_char) {
    let answers: Vec<String> = answers.iter().map(CheckAnswer::to_json).collect();
    // SAFETY: not null, as said above.
    unsafe { *json = text(format!("[{}]", answers.join(","))).into_raw() };
}

/// Has the central server that runs with the state folder `state_folder`
/// check `policy` with the programs `cn`: `json` receives their answers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_check_with_server(
    state_folder: *const c_char,
    policy: *const c_char,
    cn: *const c_char,
    wait_ms: u64,
    json: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(json, "json")?;
        // SAFETY: the header's contract for each text.
        let (state, policy, cn) = unsafe {
            (
                str_at(state_folder, "state_folder")?,
                str_at(policy, "policy")?,
                str_at(cn, "cn")?,
            )
        };
        let wait = Duration::from_millis(wait_ms);
        let answers = kmipkit_agility::check_with_server(state, policy, cn, wait)
            .map_err(|why| Failure::new(FAILED, why))?;
        give_answers(&answers, json);
        Ok(())
    })
}

// ---- the server ----

/// How a central server starts (`kmip_agility_central_options`); zero is
/// the default of each field that has one.
#[repr(C)]
pub struct kmip_agility_central_options {
    /// `sizeof(kmip_agility_central_options)`: set by its `_INIT` macro.
    pub size: usize,
    /// The folder of the policies. Required.
    pub folder: *const c_char,
    /// The server's certificate, a PEM file, with `key_file`. The identity
    /// is required, in one of its three ways: this, `certificate_pem` or
    /// `pkcs12`.
    pub certificate_file: *const c_char,
    /// Its key, a PEM file.
    pub key_file: *const c_char,
    /// The authorities of the clients' certificates, a PEM file. This or
    /// `ca_pem` is required: every client shows a certificate.
    pub ca_file: *const c_char,
    /// Where it listens; null: `0.0.0.0:5696`.
    pub address: *const c_char,
    /// How often it reads the folder, in milliseconds; 0: every second.
    pub every_ms: u64,
    /// How often it asks each client something; 0: every 10 seconds.
    pub ping_ms: u64,
    /// Publish only policies signed by one of these keys; none: no
    /// signature asked for.
    pub signed_by: *const *const kmip_agility_trusted_key,
    /// How many.
    pub signed_by_count: usize,
    /// The assignments; null: `clients.yaml` in the folder.
    pub clients_file: *const c_char,
    /// The state folder; null: `.state` in the folder.
    pub state_folder: *const c_char,
    /// TLS handshakes at once; 0: 64.
    pub handshakes: usize,
    /// TLS handshakes at once from one address; 0: 8.
    pub handshakes_per_address: usize,
    /// How long a handshake may take, in milliseconds; 0: 5 seconds.
    pub handshake_timeout_ms: u64,
    /// Connections open at once; 0: 2048.
    pub max_connections: usize,
    /// The TLS 1.2 ciphers accepted, in OpenSSL's syntax; null: those of
    /// Mozilla's "intermediate" configuration for servers.
    pub cipher_list: *const c_char,
    /// The TLS 1.3 cipher suites accepted, in OpenSSL's syntax; null: the
    /// default three.
    pub cipher_suites: *const c_char,
    /// The oldest TLS accepted: `KMIP_TLS_1_2` or `KMIP_TLS_1_3`; 0: TLS 1.2.
    pub minimum_tls_version: u32,
    /// How long a whole message may take, in milliseconds; 0: 120 seconds,
    /// or `timeout_ms` if that is longer or for ever; negative
    /// (`(uint64_t)-1`), from 1.3.0 on: no bound beyond `timeout_ms` for
    /// each read and write.
    ///
    pub message_timeout_ms: u64,
    /// The certificate (and its chain), PEM in memory, with `key_pem`: in
    /// place of `certificate_file` and `key_file`. A library from 1.1.0 to
    /// 1.2.x does not know this field nor those after it, and refuses them;
    /// 1.0.x ignores them, and says nothing.
    pub certificate_pem: kmip_bytes,
    /// Its key, PEM in memory.
    pub key_pem: kmip_bytes,
    /// The certificate and its key as a PKCS #12 archive.
    pub pkcs12: kmip_bytes,
    /// The password of the archive; null: "".
    pub pkcs12_password: *const c_char,
    /// The passphrase of the key of `key_file` or `key_pem`, if encrypted.
    pub key_passphrase: *const c_char,
    /// The authorities of the clients' certificates, PEM in memory.
    pub ca_pem: kmip_bytes,
    /// How long to wait for each read and write on a connection, in
    /// milliseconds; 0: 30 seconds; negative: for ever.
    pub timeout_ms: i64,
    /// How long each wait for a connection lasts, in milliseconds, before
    /// the server waits again; 0: 5 minutes; negative: for as long as it
    /// takes.
    pub accept_timeout_ms: i64,
    /// The largest answer to a check read, in bytes; 0: 2 MiB.
    pub max_message_size: usize,
    /// The deepest nesting accepted; 0: 64 levels; at most 128.
    pub max_depth: usize,
    /// Connections open at once with one Common Name; 0: 256.
    pub max_connections_per_client: usize,
    /// The certificate revocation lists the clients' certificates are looked
    /// for in, a PEM file, read again for each connection; null: none.
    pub crl_file: *const c_char,
    /// Revocation lists, PEM in memory.
    pub crl_pem: kmip_bytes,
    /// Accept only clients whose certificate is for one of these names; none:
    /// any that an authority signed.
    pub server_names: *const *const c_char,
    /// How many.
    pub server_names_count: usize,
    /// The most items of a message read; 0: 16,384, and in the answer to a
    /// check too.
    pub max_message_items: usize,
    /// More files of authorities, PEM: those of all of them, of `ca_file` and of
    /// `ca_pem` count.
    pub ca_files: *const *const c_char,
    /// How many.
    pub ca_files_count: usize,
    /// More files of revocation lists, PEM, each read again for each connection:
    /// those of all of them, of `crl_file` and of `crl_pem` count.
    pub crl_files: *const *const c_char,
    /// How many.
    pub crl_files_count: usize,
    /// Look for the `server_names` in the Common Name too, of a certificate that has
    /// no host name in its Subject Alternative Name.
    pub allow_common_name: bool,
}

/// The listener with the certificate of `options`, given in one of the three
/// ways, and the authorities of the clients.
unsafe fn identity(options: &kmip_agility_central_options) -> Result<ListenerConfig, Failure> {
    // SAFETY: the header's contract for each field.
    let (certificate_file, key_file, archive_password, passphrase, ca_file) = unsafe {
        (
            optional(options.certificate_file, "options.certificate_file")?,
            optional(options.key_file, "options.key_file")?,
            optional(options.pkcs12_password, "options.pkcs12_password")?,
            optional(options.key_passphrase, "options.key_passphrase")?,
            optional(options.ca_file, "options.ca_file")?,
        )
    };
    // SAFETY: the header's contract for the bytes of each field.
    let given = |bytes, field| unsafe { crate::options::bytes(bytes, field) };
    let certificate_pem = given(options.certificate_pem, "certificate_pem")?;
    let key_pem = given(options.key_pem, "key_pem")?.map(Zeroizing::new);
    let archive = given(options.pkcs12, "pkcs12")?.map(Zeroizing::new);
    let ca_pem = given(options.ca_pem, "ca_pem")?;

    let listener = ListenerConfig::new();
    let mut listener = match (
        certificate_file,
        key_file,
        certificate_pem,
        key_pem,
        archive,
    ) {
        (Some(certificate), Some(key), None, None, None) => {
            listener.identity_files(certificate, key)
        }
        (None, None, Some(certificate), Some(mut key), None) => {
            listener.identity_pem(certificate, std::mem::take(&mut *key))
        }
        (None, None, None, None, Some(mut archive)) => listener.identity_pkcs12(
            std::mem::take(&mut *archive),
            archive_password.unwrap_or_default(),
        ),
        _ => {
            return Err(Failure::argument(
                "the certificate of the server is options.certificate_file and key_file, or \
                 certificate_pem and key_pem, or pkcs12: one of the three",
            ));
        }
    };
    if let Some(passphrase) = passphrase {
        listener = listener.key_passphrase(passphrase);
    }
    // SAFETY: the header says each has its count of texts.
    let (ca_files, crl_files) = unsafe {
        (
            array_at(options.ca_files, options.ca_files_count, "options.ca_files"),
            array_at(
                options.crl_files,
                options.crl_files_count,
                "options.crl_files",
            ),
        )
    };
    let (ca_files, crl_files) = (ca_files?, crl_files?);
    if ca_file.is_none() && ca_pem.is_none() && ca_files.is_empty() {
        return Err(Failure::argument(
            "options.ca_file, ca_files or ca_pem is required: every client shows a certificate",
        ));
    }
    if let Some(path) = ca_file {
        listener = listener.ca_file(path);
    }
    for path in ca_files {
        // SAFETY: each is a text of the caller.
        listener = listener.ca_file(unsafe { str_at(*path, "a file of ca_files") }?);
    }
    if let Some(pem) = ca_pem {
        listener = listener.ca_pem(pem);
    }
    // SAFETY: the header's contract for the text.
    if let Some(path) = unsafe { optional(options.crl_file, "options.crl_file") }? {
        listener = listener.crl_file(path);
    }
    for path in crl_files {
        // SAFETY: each is a text of the caller.
        listener = listener.crl_file(unsafe { str_at(*path, "a file of crl_files") }?);
    }
    if let Some(pem) = given(options.crl_pem, "crl_pem")? {
        listener = listener.crl_pem(pem);
    }
    // SAFETY: the header says `server_names` has `server_names_count` texts.
    let names = unsafe {
        array_at(
            options.server_names,
            options.server_names_count,
            "options.server_names",
        )
    }?;
    for name in names {
        // SAFETY: each is a text of the caller.
        listener = listener.server_name(unsafe { str_at(*name, "a name of server_names") }?);
    }
    if options.allow_common_name {
        listener = listener.allow_common_name();
    }
    Ok(listener)
}

/// A central server, running (`kmip_agility_central`).
pub struct kmip_agility_central {
    server: CentralServer,
    address: CString,
}

unsafe fn central_at<'a>(
    central: *const kmip_agility_central,
) -> Result<&'a kmip_agility_central, Failure> {
    // SAFETY: null or a server of this library.
    unsafe { central.as_ref() }.ok_or_else(|| Failure::argument("central is null"))
}

/// Starts a central server as `options` say; it serves until it is stopped
/// or freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_start(
    options: *const kmip_agility_central_options,
    out: *mut *mut kmip_agility_central,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: null or the caller's structure.
        let options = unsafe { sized(options, "options") }?
            .ok_or_else(|| Failure::argument("options is null"))?;
        // SAFETY: the header's contract for each field.
        let (folder, address, clients, state, keys) = unsafe {
            (
                str_at(options.folder, "options.folder")?,
                optional(options.address, "options.address")?,
                optional(options.clients_file, "options.clients_file")?,
                optional(options.state_folder, "options.state_folder")?,
                signers(options.signed_by, options.signed_by_count)?,
            )
        };
        // SAFETY: the same.
        let (list, suites) = unsafe {
            (
                optional(options.cipher_list, "options.cipher_list")?,
                optional(options.cipher_suites, "options.cipher_suites")?,
            )
        };
        // SAFETY: the same.
        let mut listener = unsafe { identity(&options) }?;
        if let Some(list) = list {
            listener = listener.cipher_list(list);
        }
        if let Some(suites) = suites {
            listener = listener.cipher_suites(suites);
        }
        listener = match options.minimum_tls_version {
            0 => listener,
            TLS_1_2 => listener.minimum_version(TlsVersion::Tls12),
            TLS_1_3 => listener.minimum_version(TlsVersion::Tls13),
            _ => {
                return Err(Failure::argument(
                    "options.minimum_tls_version is not one of KMIP_TLS_*",
                ));
            }
        };
        // A negative number, in the unsigned field of 1.1.0, is one past the
        // largest of an `int64_t`.
        if let Some(whole) = wait(options.message_timeout_ms.cast_signed()) {
            listener = listener.message_timeout(whole);
        }
        if let Some(each) = wait(options.timeout_ms) {
            listener = listener.timeout(each);
        }
        if let Some(accept) = wait(options.accept_timeout_ms) {
            listener = listener.accept_timeout(accept);
        }
        let largest = match options.max_message_size {
            0 => DEFAULT_MAX_MESSAGE_SIZE,
            given => given,
        };
        if let Some(mut limits) = limits(largest, options.max_depth) {
            limits.max_message_items = options.max_message_items;
            listener = listener.limits(limits);
        }
        // An option at zero is its default.
        let mut builder = CentralServer::builder(folder, listener)
            .every(Duration::from_millis(options.every_ms))
            .ping_every(Duration::from_millis(options.ping_ms))
            .handshakes(options.handshakes)
            .handshakes_per_address(options.handshakes_per_address)
            .handshake_timeout(Duration::from_millis(options.handshake_timeout_ms))
            .max_connections(options.max_connections)
            .max_connections_per_client(options.max_connections_per_client);
        if let Some(address) = address {
            builder = builder.address(address);
        }
        for key in keys {
            builder = builder.signed_by(key);
        }
        if let Some(clients) = clients {
            builder = builder.clients(clients);
        }
        if let Some(state) = state {
            builder = builder.state(state);
        }
        let server = builder
            .start()
            .map_err(|why| Failure::from(kmipkit::Error::from(why)))?;
        let address = text(server.local_addr().to_string());
        // SAFETY: checked not null.
        unsafe { *out = Box::into_raw(Box::new(kmip_agility_central { server, address })) };
        Ok(())
    })
}

/// The address it listens on (`127.0.0.1:5696`): with port 0 asked for,
/// the port given.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_address(
    central: *const kmip_agility_central,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: the header's contract for `central`.
        unsafe { central_at(central) }.map_or(ptr::null(), |central| central.address.as_ptr())
    })
}

/// Its port.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_port(central: *const kmip_agility_central) -> u16 {
    guard_value(0, || {
        // SAFETY: the header's contract for `central`.
        unsafe { central_at(central) }.map_or(0, |central| central.server.local_addr().port())
    })
}

/// Reads the folder now and pushes what changed; `names` receives the
/// names of the policies with a new version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_refresh(
    central: *const kmip_agility_central,
    names: *mut *mut kmip_agility_strings,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(names, "names")?;
        // SAFETY: the header's contract for `central`.
        let refreshed = unsafe { central_at(central) }?.server.refresh();
        give_strings(refreshed, names);
        Ok(())
    })
}

/// The policies it gives: `names`, in order, and in `identifiers` the
/// *Unique Identifier* of the version of each.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_policies(
    central: *const kmip_agility_central,
    names: *mut *mut kmip_agility_strings,
    identifiers: *mut *mut kmip_agility_strings,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(names, "names")?;
        required(identifiers, "identifiers")?;
        // SAFETY: the header's contract for `central`.
        let policies = unsafe { central_at(central) }?.server.policies();
        let (named, versions) = policies.into_iter().unzip();
        give_strings(named, names);
        give_strings(versions, identifiers);
        Ok(())
    })
}

/// What it knows now, as its `status.json` says it: JSON, for the caller
/// to free with `kmip_agility_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_status(
    central: *const kmip_agility_central,
    json: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(json, "json")?;
        // SAFETY: the header's contract for `central`.
        let status = unsafe { central_at(central) }?.server.status().to_json();
        // SAFETY: checked not null.
        unsafe { *json = text(status).into_raw() };
        Ok(())
    })
}

/// Whether something in `json`, a status of a central server
/// (`kmip_agility_central_status`, or its `status.json`), needs a person.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_status_has_trouble(
    json: *const c_char,
    trouble: *mut bool,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(trouble, "trouble")?;
        // SAFETY: the header's contract for `json`.
        let status = Status::from_json(unsafe { str_at(json, "json") }?)
            .map_err(|why| Failure::argument(format!("json is {why}")))?;
        // SAFETY: checked not null.
        unsafe { *trouble = status.has_trouble() };
        Ok(())
    })
}

/// What it knows of each connection, a JSON array, for the caller to free
/// with `kmip_agility_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_clients(
    central: *const kmip_agility_central,
    json: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(json, "json")?;
        // SAFETY: the header's contract for `central`.
        let clients = unsafe { central_at(central) }?.server.clients();
        let clients: Vec<String> = clients.iter().map(ClientReport::to_json).collect();
        // SAFETY: checked not null.
        unsafe { *json = text(format!("[{}]", clients.join(","))).into_raw() };
        Ok(())
    })
}

/// Asks the programs `cn` that listen whether their KMSs can make the keys
/// of `policy`: `json` receives their answers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_check(
    central: *const kmip_agility_central,
    policy: *const c_char,
    cn: *const c_char,
    wait_ms: u64,
    json: *mut *mut c_char,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(json, "json")?;
        // SAFETY: the header's contract for each argument.
        let (central, policy, cn) = unsafe {
            (
                central_at(central)?,
                str_at(policy, "policy")?,
                str_at(cn, "cn")?,
            )
        };
        let wait = Duration::from_millis(wait_ms);
        give_answers(&central.server.check(policy, cn, wait)?, json);
        Ok(())
    })
}

/// Stops it and frees it: the port is released, the connections that
/// listen are closed. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_central_free(central: *mut kmip_agility_central) {
    guard_void(|| {
        if !central.is_null() {
            // SAFETY: a server this library made, not freed before.
            let mut central = unsafe { Box::from_raw(central) };
            central.server.stop();
        }
    })
}
