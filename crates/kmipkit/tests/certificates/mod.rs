//! Certificates made for a test, and a TLS acceptor that uses them: shared
//! by the tests that run the client against a listener on the loopback
//! interface (`tls.rs`, `https.rs`).
#![allow(dead_code)] // each test binary uses a different part

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::transport::tls::TlsConfig;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{
    SslAcceptor, SslAcceptorBuilder, SslMethod, SslOptions, SslSessionCacheMode, SslVerifyMode,
    SslVersion,
};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, CrlNumber, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509CrlBuilder, X509NameBuilder, X509RevokedBuilder};

/// The passphrase of the encrypted keys of the tests.
pub const KEY_PASSPHRASE: &str = "kmipkit test passphrase";

/// A certificate and its private key.
#[derive(Clone)]
pub struct Identity {
    pub certificate: X509,
    pub key: PKey<Private>,
}

impl Identity {
    pub fn certificate_pem(&self) -> Vec<u8> {
        self.certificate.to_pem().unwrap()
    }

    pub fn key_pem(&self) -> Vec<u8> {
        self.key.private_key_to_pem_pkcs8().unwrap()
    }

    /// The key in PEM, encrypted with [`KEY_PASSPHRASE`] (PKCS #8).
    pub fn encrypted_key_pem(&self) -> Vec<u8> {
        self.key
            .private_key_to_pem_pkcs8_passphrase(
                openssl::symm::Cipher::aes_256_cbc(),
                KEY_PASSPHRASE.as_bytes(),
            )
            .unwrap()
    }

    /// The key in PEM, encrypted with [`KEY_PASSPHRASE`] in OpenSSL's older
    /// form (`Proc-Type: 4,ENCRYPTED`).
    pub fn encrypted_key_pem_traditional(&self) -> Vec<u8> {
        self.key
            .ec_key()
            .unwrap()
            .private_key_to_pem_passphrase(
                openssl::symm::Cipher::aes_256_cbc(),
                KEY_PASSPHRASE.as_bytes(),
            )
            .unwrap()
    }
}

impl Identity {
    /// The revocation list of this authority, in PEM, with `revoked` in it. Its
    /// *Next Update* is in so many days, or was if they are negative.
    pub fn revocation_list(&self, revoked: &[&Identity], days: i64) -> Vec<u8> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let day = |days: i64| Asn1Time::from_unix(now.as_secs() as i64 + days * 86_400).unwrap();
        let mut list = X509CrlBuilder::new().unwrap();
        list.set_issuer_name(self.certificate.subject_name())
            .unwrap();
        list.set_last_update(&day(-7)).unwrap();
        list.set_next_update(&day(days)).unwrap();
        let number = CrlNumber::new(BigNum::from_u32(1).unwrap()).unwrap();
        list.append_extension(number.build().unwrap()).unwrap();
        let unused = X509::builder().unwrap();
        let context = unused.x509v3_context(Some(&self.certificate), None);
        let signer = AuthorityKeyIdentifier::new().keyid(true).build(&context);
        list.append_extension(signer.unwrap()).unwrap();
        for identity in revoked {
            let mut entry = X509RevokedBuilder::new().unwrap();
            entry.set_revocation_date(&day(-1)).unwrap();
            entry
                .set_serial_number(identity.certificate.serial_number())
                .unwrap();
            list.add_revoked(entry.build()).unwrap();
        }
        list.sign(&self.key, digest(&self.key)).unwrap();
        list.build().unwrap().to_pem().unwrap()
    }
}

/// Makes a certificate for `name`, signed by `issuer` (or by itself, as a
/// certificate authority). `dns` is the host name it is valid for.
pub fn identity(name: &str, issuer: Option<&Identity>, dns: Option<&str>) -> Identity {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    certified(key, name, issuer, dns, issuer.is_none())
}

/// What a certificate is signed with: SHA-384 goes with P-384.
fn digest(key: &PKey<Private>) -> MessageDigest {
    if key.bits() == 384 {
        MessageDigest::sha384()
    } else {
        MessageDigest::sha256()
    }
}

/// A certificate for `key`, as [`identity`] makes one; `authority` says
/// whether it may sign others.
pub fn certified(
    key: PKey<Private>,
    name: &str,
    issuer: Option<&Identity>,
    dns: Option<&str>,
    authority: bool,
) -> Identity {
    let days = |days| Asn1Time::days_from_now(days).unwrap();
    lasting(key, name, issuer, dns, authority, [days(0), days(1)])
}

/// A certificate of a client that ended yesterday.
pub fn ended(name: &str, issuer: &Identity) -> Identity {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let ago = |days: i64| Asn1Time::from_unix(now.as_secs() as i64 - days * 86_400).unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    lasting(key, name, Some(issuer), None, false, [ago(2), ago(1)])
}

/// A certificate of a client that ends in so many `seconds`.
pub fn ending_in(name: &str, issuer: &Identity, seconds: i64) -> Identity {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let at = |seconds: i64| Asn1Time::from_unix(now.as_secs() as i64 + seconds).unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    lasting(key, name, Some(issuer), None, false, [at(-60), at(seconds)])
}

/// [`certified`], from one moment to another.
fn lasting(
    key: PKey<Private>,
    name: &str,
    issuer: Option<&Identity>,
    dns: Option<&str>,
    authority: bool,
    [begin, end]: [Asn1Time; 2],
) -> Identity {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(name.len() as u32 + 1).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&subject).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder.set_not_before(&begin).unwrap();
    builder.set_not_after(&end).unwrap();
    match issuer {
        Some(issuer) => {
            builder
                .set_issuer_name(issuer.certificate.subject_name())
                .unwrap();
            if let Some(dns) = dns {
                let context = builder.x509v3_context(Some(&issuer.certificate), None);
                let names = SubjectAlternativeName::new()
                    .dns(dns)
                    .build(&context)
                    .unwrap();
                builder.append_extension(names).unwrap();
            }
            // Which authority signed it, by its key: the authorities of two
            // tests have the same name, and one that trusts both must not
            // have to guess (OpenSSL on Windows guessed the other).
            let context = builder.x509v3_context(Some(&issuer.certificate), None);
            let signer = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&context)
                .unwrap();
            builder.append_extension(signer).unwrap();
            if authority {
                let may_sign = BasicConstraints::new().critical().ca().build().unwrap();
                builder.append_extension(may_sign).unwrap();
                let context = builder.x509v3_context(Some(&issuer.certificate), None);
                let own_key = SubjectKeyIdentifier::new().build(&context).unwrap();
                builder.append_extension(own_key).unwrap();
            }
            builder.sign(&issuer.key, digest(&issuer.key)).unwrap();
        }
        None => {
            builder.set_issuer_name(&subject).unwrap();
            let authority = BasicConstraints::new().critical().ca().build().unwrap();
            builder.append_extension(authority).unwrap();
            let context = builder.x509v3_context(None, None);
            let own_key = SubjectKeyIdentifier::new().build(&context).unwrap();
            builder.append_extension(own_key).unwrap();
            builder.sign(&key, digest(&key)).unwrap();
        }
    }
    Identity {
        certificate: builder.build(),
        key,
    }
}

/// The certificates of one test: an authority, a server certificate for
/// `localhost` and a client certificate.
#[derive(Clone)]
pub struct Certificates {
    pub authority: Identity,
    pub server: Identity,
    pub client: Identity,
    /// The authority between `authority` and the other two, if there is
    /// one: each side sends it after its own certificate.
    pub intermediate: Option<Identity>,
}

impl Certificates {
    pub fn new() -> Certificates {
        let authority = identity("Test CA", None, None);
        Certificates {
            server: identity("server", Some(&authority), Some("localhost")),
            client: identity("client", Some(&authority), None),
            authority,
            intermediate: None,
        }
    }

    /// The same with RSA keys (3072 bits) and an authority in between: each
    /// side verifies a chain of three.
    pub fn rsa_chain() -> Certificates {
        let key = || PKey::from_rsa(Rsa::generate(3072).unwrap()).unwrap();
        let authority = certified(key(), "Test root CA", None, None, true);
        let between = certified(key(), "Test issuing CA", Some(&authority), None, true);
        Certificates {
            server: certified(key(), "server", Some(&between), Some("localhost"), false),
            client: certified(key(), "client", Some(&between), None, false),
            authority,
            intermediate: Some(between),
        }
    }

    /// The same, but for a server whose name, `kms.example.com`, is in the
    /// *Common Name* of its certificate and nowhere else.
    pub fn with_only_a_common_name(&self) -> Certificates {
        Certificates {
            server: identity("kms.example.com", Some(&self.authority), None),
            ..self.clone()
        }
    }

    /// The certificate of the client in PEM, followed by the one that
    /// signed it if that is not the authority.
    pub fn client_pem(&self) -> Vec<u8> {
        let mut pem = self.client.certificate_pem();
        if let Some(between) = &self.intermediate {
            pem.extend(between.certificate_pem());
        }
        pem
    }

    /// Settings that trust the authority and present the client certificate.
    pub fn config(&self) -> TlsConfig {
        TlsConfig::new()
            .ca_pem(self.authority.certificate_pem())
            .identity_pem(self.client_pem(), self.client.key_pem())
            .timeout(Some(Duration::from_secs(10)))
    }
}

impl Certificates {
    /// A TLS acceptor for exactly the protocol version `tls`, with the
    /// server certificate, that requires a client certificate signed by the
    /// authority. Still a builder, for the tests that change it.
    pub fn acceptor(&self, tls: SslVersion) -> SslAcceptorBuilder {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_min_proto_version(Some(tls)).unwrap();
        acceptor.set_max_proto_version(Some(tls)).unwrap();
        acceptor.set_certificate(&self.server.certificate).unwrap();
        acceptor.set_private_key(&self.server.key).unwrap();
        if let Some(between) = &self.intermediate {
            acceptor
                .add_extra_chain_cert(between.certificate.clone())
                .unwrap();
        }
        acceptor
            .cert_store_mut()
            .add_cert(self.authority.certificate.clone())
            .unwrap();
        acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        // A whole handshake each time, as `ListenerConfig` does and says why.
        acceptor.set_options(SslOptions::NO_TICKET);
        acceptor.set_num_tickets(0).unwrap();
        acceptor.set_session_cache_mode(SslSessionCacheMode::OFF);
        acceptor
    }

    /// An [`acceptor`](Certificates::acceptor) that gives sessions and takes
    /// them up, as most servers do.
    pub fn acceptor_with_sessions(&self, tls: SslVersion) -> SslAcceptorBuilder {
        let mut acceptor = self.acceptor(tls);
        acceptor.clear_options(SslOptions::NO_TICKET);
        acceptor.set_num_tickets(2).unwrap();
        acceptor.set_session_cache_mode(SslSessionCacheMode::SERVER);
        acceptor.set_session_id_context(b"kmipkit").unwrap();
        acceptor
    }
}
