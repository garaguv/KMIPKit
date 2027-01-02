//! The connection itself: the versions of TLS the server accepts, and
//! whether it can be reached at an IPv6 address. The KMIP Profiles require
//! TLS 1.2 or later; the library offers nothing older.

use std::net::{IpAddr, ToSocketAddrs};

use kmipkit::spec::QueryFunction;
use kmipkit::transport::tls::TlsVersion;

use crate::harness::{Area, Checked, Reach, Session, ensure};
use crate::options::option;

const AREA: Area = Area::Connection;

pub fn run(s: &mut Session) {
    // [connection/tls-1-2]
    // The server answers a Query to a client that offers TLS 1.2 and nothing newer.
    // No message here: what is tried is the handshake; the request is a Query of the Server
    // Information.
    s.check(
        AREA,
        "TLS 1.2",
        "nothing newer offered",
        "Query (Server Information), offering TLS 1.2 at most",
        |s| {
            s.reach(Reach {
                maximum_tls: Some(TlsVersion::Tls12),
                ..Reach::default()
            });
            query(s)
        },
    );
    // [connection/tls-1-3]
    // The server answers a Query to a client that accepts TLS 1.3 and nothing older.
    // No message here: what is tried is the handshake; the request is a Query of the Server
    // Information.
    s.check(
        AREA,
        "TLS 1.3",
        "nothing older accepted",
        "Query (Server Information), accepting TLS 1.3 only",
        |s| {
            s.reach(Reach {
                minimum_tls: Some(TlsVersion::Tls13),
                ..Reach::default()
            });
            query(s)
        },
    );
    if openssl::version::number() >= 0x3050_0000 {
        // [connection/tls-1-3-with-x25519mlkem768]
        // The server agrees on X25519MLKEM768, a key exchange with a post-quantum part, when the
        // client offers TLS 1.3 and no other group.
        // No message here: what is tried is the handshake; the request is a Query of the Server
        // Information.
        s.check(
            AREA,
            "TLS 1.3 with X25519MLKEM768",
            "the hybrid post-quantum group alone",
            "Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only",
            |s| {
                s.reach(Reach {
                    minimum_tls: Some(TlsVersion::Tls13),
                    groups: Some("X25519MLKEM768".into()),
                    ..Reach::default()
                });
                query(s)?;
                let group = s.client()?.tls_details().and_then(|details| details.group);
                ensure(group.as_deref() == Some("X25519MLKEM768"), || {
                    format!("the connection agreed on {group:?}")
                })
            },
        );
    } else {
        s.not_run(
            AREA,
            "TLS 1.3 with X25519MLKEM768",
            "the hybrid post-quantum group alone",
            "Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only",
            "the OpenSSL of this program is older than 3.5",
        );
    }
    match ipv6_address() {
        // [connection/ipv6]
        // The server answers at the IPv6 address of --ipv6-host. Without that option the check is
        // not run.
        // No message here: what is tried is the network; the request is a Query of the Server
        // Information.
        Some(address) => s.check(
            AREA,
            "IPv6",
            "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)",
            |s| {
                s.reach(Reach {
                    address: Some(address.clone()),
                    ..Reach::default()
                });
                s.note(format!("address: {address}"));
                query(s)
            },
        ),
        None => s.not_run(
            AREA,
            "IPv6",
            "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)",
            "needs --ipv6-host",
        ),
    }
}

fn query(s: &mut Session) -> Checked {
    s.go("Query", |c| {
        c.query([QueryFunction::QueryServerInformation])
    })
    .map(|_| ())
}

/// `--ipv6-host`, else `--host` if it is an IPv6 address or a name with one.
pub fn ipv6_address() -> Option<String> {
    if let Some(address) = option("ipv6-host") {
        return Some(address);
    }
    let host = option("host")?;
    if let Ok(IpAddr::V6(_)) = host.parse::<IpAddr>() {
        return Some(host);
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    (host.as_str(), 0)
        .to_socket_addrs()
        .ok()?
        .find(|address| address.is_ipv6())
        .map(|address| address.ip().to_string())
}
