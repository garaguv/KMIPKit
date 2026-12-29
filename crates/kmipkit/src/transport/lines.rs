//! What the transports write in the library's logs ([`crate::logging`]):
//! the same lines from the blocking ones and from the asynchronous ones.

use openssl::ssl::SslRef;

use super::https::Response;
use super::{Encoding, Error};
use crate::logging::{TRANSPORT, log_line};

/// A TCP connection is open, and the TLS handshake starts.
pub(super) fn handshaking(host: &str, port: u16, name: &str, verify: bool) {
    log_line!(
        trace,
        TRANSPORT,
        "TCP connection to {host}:{port} open; TLS handshake with server name {name}, \
         certificate checked: {verify}"
    );
}

/// The TLS handshake is done.
pub(super) fn handshaken(host: &str, port: u16, session: &SslRef) {
    log_line!(
        debug,
        TRANSPORT,
        "TLS handshake with {host}:{port} done: {}, {}{}",
        session.version_str(),
        session
            .current_cipher()
            .map_or("no cipher suite", |cipher| cipher.name()),
        if session.session_reused() {
            ", TLS session reused"
        } else {
            ""
        }
    );
}

/// A server failed a handshake in which it was offered a session: it is
/// connected to again, for a whole one.
pub(super) fn whole_handshake(host: &str, port: u16, error: &Error) {
    log_line!(
        debug,
        TRANSPORT,
        "{host}:{port} failed the handshake with a TLS session offered ({error}); \
         connecting again without one"
    );
}

/// A connection was not opened. The client says it too, as the failure of
/// a call; a transport used on its own has only this line.
pub(super) fn not_opened(host: &str, port: u16, error: &Error) {
    log_line!(debug, TRANSPORT, "no connection to {host}:{port}: {error}");
}

/// A whole message was written over TLS.
pub(super) fn wrote(bytes: usize, encoding: Encoding) {
    log_line!(
        trace,
        TRANSPORT,
        "wrote {bytes} bytes of {} over TLS",
        encoding.name()
    );
}

/// A whole message was read over TLS.
pub(super) fn read(bytes: usize, encoding: Encoding) {
    log_line!(
        trace,
        TRANSPORT,
        "read {bytes} bytes of {} over TLS",
        encoding.name()
    );
}

/// A request target without its query, which may hold a credential: what is
/// said of it to people.
pub(super) fn without_query(target: &str) -> &str {
    target.split('?').next().unwrap_or_default()
}

/// An HTTP request was written.
pub(super) fn posted(path: &str, bytes: usize, encoding: Encoding) {
    log_line!(
        trace,
        TRANSPORT,
        "HTTP POST {} with {bytes} bytes of {}",
        without_query(path),
        encoding.name()
    );
}

/// An HTTP response was read.
pub(super) fn answered(response: &Response) {
    log_line!(
        trace,
        TRANSPORT,
        "HTTP {} {} with {} bytes; connection kept: {}",
        response.status,
        response.reason,
        response.body.len(),
        response.keep_alive
    );
}
