//! A TLS server whose private key never leaves the KMS: rustls asks for the
//! signature of each handshake, and the KMS makes it.
//!
//! `KmsKey` and `KmsSigner` are what a program needs, to copy. The client that
//! connects here uses OpenSSL, and knows nothing of the KMS.
//!
//! ```text
//! cargo run --example tls_key
//! ```

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;

use kmipkit::client::{Pool, WithAttributes};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::signing::SigningKey;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, PaddingMethod,
    RecommendedCurve,
};
use kmipkit::{Client, Error};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{SslConnector, SslMethod};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509, X509NameBuilder};
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::sign::{CertifiedKey, Signer, SingleCertAndKey};
use rustls::{ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme, StreamOwned};

/// A way to sign, as TLS and as KMIP name it.
type Scheme = (
    SignatureScheme,
    Option<HashingAlgorithm>,
    Option<PaddingMethod>,
);

/// The schemes of each kind of key, the best one first.
const P256: &[Scheme] = &[(
    SignatureScheme::ECDSA_NISTP256_SHA256,
    Some(HashingAlgorithm::Sha256),
    None,
)];
#[allow(dead_code)] // for a program whose key is of RSA
const RSA: &[Scheme] = &[
    (
        SignatureScheme::RSA_PSS_SHA256,
        Some(HashingAlgorithm::Sha256),
        Some(PaddingMethod::Pss),
    ),
    // TLS 1.2 only.
    (
        SignatureScheme::RSA_PKCS1_SHA256,
        Some(HashingAlgorithm::Sha256),
        Some(PaddingMethod::Pkcs1V1_5),
    ),
];

/// A pair of the KMS as rustls wants a key. Each handshake takes a client of
/// the pool for one *Sign*.
#[derive(Clone)]
struct KmsKey {
    pool: Pool,
    key: Arc<SigningKey>,
    kind: SignatureAlgorithm,
    schemes: &'static [Scheme],
}

/// That key, with the scheme of one handshake.
#[derive(Debug)]
struct KmsSigner {
    key: KmsKey,
    scheme: Scheme,
}

impl std::fmt::Debug for KmsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.key.fmt(f)
    }
}

impl rustls::sign::SigningKey for KmsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let mut known = self.schemes.iter();
        let scheme = *known.find(|(scheme, ..)| offered.contains(scheme))?;
        let key = self.clone();
        Some(Box::new(KmsSigner { key, scheme }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.key.public_key_der().into())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.kind
    }
}

impl Signer for KmsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let (_, hash, padding) = self.scheme;
        let sign = || {
            let mut client = self.key.pool.get()?;
            self.key.key.sign(&mut client, hash, padding, message)
        };
        // The peer sees a failed handshake, and this program why.
        sign().map_err(|error: Error| rustls::Error::General(error.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme.0
    }
}

fn main() -> ExitCode {
    common::run(|client| {
        // What was made, to remove it at the end whatever happens.
        let mut made = Vec::new();
        let result = example(client, &mut made);
        for id in made.iter().rev() {
            common::retire(client, id);
        }
        result
    })
}

fn example(client: &mut Client, made: &mut Vec<Identifier>) -> Result<(), Error> {
    // A real program has the identifiers of its key in its settings.
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Ec, 256)
        .cryptographic_domain_parameters(CryptographicDomainParameters::curve(
            RecommendedCurve::P256,
        ))
        .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
        .send()?;
    let private = pair.private_key_unique_identifier.to_string();
    let public = pair.public_key_unique_identifier.to_string();
    made.extend([private.as_str().into(), public.as_str().into()]);
    client.activate(private.as_str()).send()?;

    let key = Arc::new(SigningKey::read(client, &private, &public)?);
    let certificate = certificate(key.public_key_der());
    let key = Arc::new(KmsKey {
        pool: common::builder().pool(4)?,
        key,
        kind: SignatureAlgorithm::ECDSA,
        schemes: P256,
    });

    let chain = vec![CertificateDer::from(
        certificate.to_der().expect("a certificate"),
    )];
    // Any provider does. This one needs no more tools to be built; it is
    // deprecated because it has no post-quantum key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
            chain, key,
        ))));

    let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let port = listener.local_addr().expect("a port").port();
    let server = std::thread::spawn(move || serve(&listener, config));
    let (version, answer) = ask(port, certificate);
    server
        .join()
        .expect("the server ran")
        .expect("one connection served");
    println!("{version}, and the server says: {answer}");
    Ok(())
}

/// The server: it answers one connection.
fn serve(listener: &TcpListener, config: ServerConfig) -> std::io::Result<()> {
    let (socket, _) = listener.accept()?;
    let connection = ServerConnection::new(Arc::new(config)).map_err(std::io::Error::other)?;
    let mut stream = StreamOwned::new(connection, socket);
    stream.write_all(b"hello, signed by the KMS")?;
    stream.conn.send_close_notify();
    stream.flush()
}

/// A client that trusts the certificate, and what the server says to it.
fn ask(port: u16, trusted: X509) -> (String, String) {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("OpenSSL");
    let store = builder.cert_store_mut();
    store.add_cert(trusted).expect("a certificate");
    // This certificate is enough, without that of its authority.
    store
        .set_flags(X509VerifyFlags::PARTIAL_CHAIN)
        .expect("a flag");
    let socket = TcpStream::connect(("127.0.0.1", port)).expect("the server listens");
    let mut stream = builder
        .build()
        .connect("localhost", socket)
        .expect("a handshake");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("an answer");
    (stream.ssl().version_str().to_string(), answer)
}

/// The certificate of `public_key` for `localhost`, which a real program gets
/// from its authority. Here the authority is a key made for this run, and the
/// client trusts this certificate alone.
fn certificate(public_key: &[u8]) -> X509 {
    signed_certificate(public_key).expect("a certificate")
}

fn signed_certificate(public_key: &[u8]) -> Result<X509, ErrorStack> {
    let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let authority = PKey::from_ec_key(EcKey::generate(&curve)?)?;
    let mut issuer = X509NameBuilder::new()?;
    issuer.append_entry_by_text("CN", "Example CA")?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_issuer_name(&issuer.build())?;
    builder.set_pubkey(&*PKey::public_key_from_der(public_key)?)?;
    builder.set_not_before(&*Asn1Time::days_from_now(0)?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(1)?)?;
    let names = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&builder.x509v3_context(None, None))?;
    builder.append_extension(names)?;
    builder.append_extension(BasicConstraints::new().build()?)?;
    builder.sign(&authority, MessageDigest::sha256())?;
    Ok(builder.build())
}
