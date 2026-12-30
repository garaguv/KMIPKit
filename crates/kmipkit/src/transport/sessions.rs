//! The TLS sessions a client has, to offer one when it connects to the same
//! server again: the handshake is then shorter
//! (`docs/decisions/0088-the-client-reuses-tls-sessions.md`).
//!
//! They live inside OpenSSL's context, which is made from the settings of one
//! client builder, and end with it: no other authority, certificate, cipher
//! nor client can reach them. Inside it, a session is of one host, port and
//! name.
//!
//! A server shows no certificate in a handshake with a session, so what the
//! whole handshake checked is trusted for [`LONGEST`] at most, counted from
//! that handshake however many sessions came after it, and never beyond the
//! end of a certificate of its chain. No early data is ever sent.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use openssl::asn1::Asn1Time;
use openssl::ex_data::Index;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslRef, SslSession, SslSessionCacheMode, SslVersion,
};
use openssl::x509::X509;

use crate::module;

/// How long after a whole handshake its sessions are offered.
const LONGEST: Duration = Duration::from_secs(5 * 60);

/// How many sessions a context keeps; the oldest goes first.
const MOST: usize = 32;

static SESSIONS: LazyLock<Option<Index<SslContext, Mutex<Sessions>>>> =
    LazyLock::new(|| SslContext::new_ex_index().ok());
static CONNECTION: LazyLock<Option<Index<Ssl, Connection>>> =
    LazyLock::new(|| Ssl::new_ex_index().ok());

/// Those of one context.
#[derive(Default)]
struct Sessions {
    kept: VecDeque<Kept>,
    /// The servers that fail when they are offered one.
    not_to: Vec<Server>,
}

struct Kept {
    server: Server,
    session: SslSession,
    checked: Checked,
    /// The process that was given it. One forked from it leaves it alone, so
    /// that the two do not offer the same ticket.
    process: u32,
}

/// What a session is only for.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Server {
    pub(super) host: String,
    pub(super) port: u16,
    /// The name its certificate was checked for.
    pub(super) name: String,
}

/// A moment, by the clock of the system, which may be set back, and by the one that
/// never is, which may stand still while the computer sleeps.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Moment {
    clock: SystemTime,
    steady: Instant,
}

impl Moment {
    fn now() -> Moment {
        Moment {
            clock: SystemTime::now(),
            steady: Instant::now(),
        }
    }
}

/// The whole handshake a session comes from.
#[derive(Clone)]
struct Checked {
    /// When it began.
    at: Moment,
    /// The certificates it accepted.
    chain: Vec<X509>,
}

impl Checked {
    /// Whether another whole handshake can still be spared: not once either clock
    /// says that the time is over, nor if that of the system went back beyond it.
    fn holds(&self, now: Moment) -> bool {
        let young = |age: Option<Duration>| age.is_some_and(|age| age < LONGEST);
        young(now.clock.duration_since(self.at.clock).ok())
            && young(now.steady.checked_duration_since(self.at.steady))
            && Asn1Time::days_from_now(0)
                .is_ok_and(|now| self.chain.iter().all(|one| one.not_after() > now))
    }
}

/// What a connection under way knows of itself.
struct Connection {
    server: Server,
    began: Moment,
    /// The handshake that the session it offered comes from.
    offered: Option<Checked>,
}

/// Has a context keep the sessions its servers give.
pub(super) fn keep_in(builder: &mut SslContextBuilder) {
    let Some(index) = *SESSIONS else { return };
    builder.set_ex_data(index, Mutex::default());
    builder.set_session_cache_mode(SslSessionCacheMode::CLIENT | SslSessionCacheMode::NO_INTERNAL);
    builder.set_new_session_callback(keep);
}

/// The sessions of the context of a connection, if it keeps them.
fn of(ssl: &SslRef) -> Option<MutexGuard<'_, Sessions>> {
    let sessions = ssl.ssl_context().ex_data((*SESSIONS)?)?;
    Some(sessions.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Keeps a session `ssl` was given: at the end of the handshake with TLS 1.2,
/// at any later moment with TLS 1.3.
fn keep(ssl: &mut SslRef, session: SslSession) {
    let Some(connection) = CONNECTION.and_then(|index| ssl.ex_data(index)) else {
        return;
    };
    let checked = match &connection.offered {
        Some(checked) if ssl.session_reused() => checked.clone(),
        _ => Checked {
            at: connection.began,
            chain: ssl
                .verified_chain()
                .map(|chain| chain.iter().map(ToOwned::to_owned).collect())
                .unwrap_or_default(),
        },
    };
    let Some(mut sessions) = of(ssl) else { return };
    if sessions.not_to.contains(&connection.server) {
        return;
    }
    if sessions.kept.len() == MOST {
        sessions.kept.pop_front();
    }
    sessions.kept.push_back(Kept {
        server: connection.server.clone(),
        session,
        checked,
        process: std::process::id(),
    });
}

/// Just before the handshake of `ssl` with `server`: offers the newest session
/// of that server, if there is one and `may_offer`. Whether it did.
pub(super) fn begin(ssl: &mut Ssl, server: Server, may_offer: bool) -> bool {
    let Some(index) = *CONNECTION else {
        return false;
    };
    let kept = if may_offer { take(ssl, &server) } else { None };
    let offered = kept.and_then(|(session, checked)| {
        module::offer_session(ssl, &session).ok()?;
        Some(checked)
    });
    let did = offered.is_some();
    let connection = Connection {
        server,
        began: Moment::now(),
        offered,
    };
    ssl.set_ex_data(index, connection);
    did
}

fn take(ssl: &SslRef, server: &Server) -> Option<(SslSession, Checked)> {
    let mut sessions = of(ssl)?;
    let (process, now) = (std::process::id(), Moment::now());
    sessions
        .kept
        .retain(|one| one.checked.holds(now) && one.process == process);
    let at = sessions
        .kept
        .iter()
        .rposition(|one| one.server == *server)?;
    let one = &sessions.kept[at];
    let taken = (one.session.clone(), one.checked.clone());
    // A ticket of TLS 1.3 is used once (RFC 8446, C.4).
    if taken.0.protocol_version() == SslVersion::TLS1_3 {
        sessions.kept.remove(at);
    }
    Some(taken)
}

/// The server of `ssl` made a whole handshake after it failed one with a
/// session: it is offered none again. Some servers fail where TLS has them go on
/// with a whole handshake.
pub(super) fn offer_no_more(ssl: &SslRef) {
    let connection = CONNECTION.and_then(|index| ssl.ex_data(index));
    if let (Some(connection), Some(mut sessions)) = (connection, of(ssl)) {
        sessions.kept.retain(|one| one.server != connection.server);
        sessions.not_to.push(connection.server.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::ssl::{SslAcceptor, SslMethod, SslStream};

    use super::*;

    /// What a whole handshake checked is trusted for five minutes, however the clock
    /// is set, and not beyond the end of a certificate.
    #[test]
    fn what_was_checked_holds_for_a_while() {
        let ending_in = |days| {
            let mut certificate = X509::builder().unwrap();
            let end = Asn1Time::days_from_now(days).unwrap();
            certificate.set_not_after(&end).unwrap();
            certificate.build()
        };
        let at = Moment::now();
        // As long after by each clock.
        let holds = |clock, steady, chain| {
            let now = Moment {
                clock: at.clock + clock,
                steady: at.steady + steady,
            };
            Checked { at, chain }.holds(now)
        };
        let (none, half) = (Duration::ZERO, LONGEST / 2);
        assert!(holds(none, none, vec![ending_in(1)]));
        assert!(holds(half, half, vec![]));
        assert!(!holds(LONGEST, LONGEST, vec![]));
        // The clock was set back in between, and the computer slept.
        assert!(!holds(half, LONGEST, vec![]));
        assert!(!holds(LONGEST, half, vec![]));
        let earlier = Moment {
            clock: at.clock - LONGEST,
            ..at
        };
        assert!(!Checked { at, chain: vec![] }.holds(earlier));
        assert!(!holds(none, none, vec![ending_in(1), ending_in(0)]));
    }

    /// A server that keeps sessions, with a certificate that nobody checks.
    fn server() -> SslAcceptor {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut certificate = X509::builder().unwrap();
        certificate.set_version(2).unwrap();
        certificate.set_pubkey(&key).unwrap();
        let (from, to) = (Asn1Time::days_from_now(0), Asn1Time::days_from_now(1));
        certificate.set_not_before(&from.unwrap()).unwrap();
        certificate.set_not_after(&to.unwrap()).unwrap();
        certificate.sign(&key, MessageDigest::sha256()).unwrap();
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        server.set_certificate(&certificate.build()).unwrap();
        server.set_private_key(&key).unwrap();
        server.set_session_id_context(b"test").unwrap();
        server.build()
    }

    /// A connection that reads one byte, and with it the tickets.
    fn connection(client: &SslContext, server: &SslAcceptor) -> SslStream<TcpStream> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let accepted = listener.accept().unwrap().0;
        let mut ssl = Ssl::new(client).unwrap();
        let of = Server {
            host: "kms".into(),
            port: 5696,
            name: "kms".into(),
        };
        begin(&mut ssl, of, true);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut stream = server.accept(accepted).unwrap();
                stream.write_all(b"!").unwrap();
                stream.shutdown().unwrap();
            });
            let mut stream = ssl.connect(tcp).unwrap();
            stream.read_exact(&mut [0]).unwrap();
            stream.shutdown().unwrap();
            stream
        })
    }

    /// The five minutes are of the whole handshake: a session given by a
    /// connection that offered another is not younger than it. And a ticket
    /// of TLS 1.3 is offered once, while a session of TLS 1.2 stays.
    #[test]
    fn a_session_is_as_old_as_its_whole_handshake() {
        let server = server();
        for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
            let mut client = SslContext::builder(SslMethod::tls_client()).unwrap();
            client.set_max_proto_version(Some(version)).unwrap();
            keep_in(&mut client);
            let client = client.build();

            let first = connection(&client, &server);
            assert!(!first.ssl().session_reused());
            let earlier = Moment {
                clock: SystemTime::now() - LONGEST / 2,
                ..Moment::now()
            };
            let given = {
                let mut sessions = of(first.ssl()).unwrap();
                for one in &mut sessions.kept {
                    one.checked.at = earlier;
                }
                sessions.kept.len()
            };
            assert!(given > 0);

            let second = connection(&client, &server);
            assert!(second.ssl().session_reused());
            {
                let mut sessions = of(second.ssl()).unwrap();
                assert!(sessions.kept.iter().all(|one| one.checked.at == earlier));
                sessions.kept.truncate(1);
            }
            let kms = Server {
                host: "kms".into(),
                port: 5696,
                name: "kms".into(),
            };
            assert!(take(second.ssl(), &kms).is_some());
            let again = take(second.ssl(), &kms).is_some();
            assert_eq!(again, version == SslVersion::TLS1_2);

            // Too old: a whole one.
            connection(&client, &server);
            for one in &mut of(second.ssl()).unwrap().kept {
                one.checked.at.clock -= LONGEST;
            }
            let last = connection(&client, &server);
            assert!(!last.ssl().session_reused());
        }
    }

    /// A session is of one host, one port and one name.
    #[test]
    fn a_session_is_of_one_server() {
        let mut client = SslContext::builder(SslMethod::tls_client()).unwrap();
        keep_in(&mut client);
        let stream = connection(&client.build(), &server());
        let other = |host: &str, port, name: &str| {
            let (host, name) = (host.to_string(), name.to_string());
            take(stream.ssl(), &Server { host, port, name }).is_none()
        };
        assert!(other("kms2", 5696, "kms"));
        assert!(other("kms", 5697, "kms"));
        assert!(other("kms", 5696, "kms2"));
        assert!(!other("kms", 5696, "kms"));
        // Nor is it of a process forked from this one.
        for one in &mut of(stream.ssl()).unwrap().kept {
            one.process += 1;
        }
        assert!(other("kms", 5696, "kms"));
    }
}
