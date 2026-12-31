//! A key of the KMS as what other libraries sign and decrypt with
//! (docs/platform-keys.md), and the keys of tokens over a change
//! (docs/jwt.md). The library verifies each signature with the public key
//! before it gives it, so one that arrives is right.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use kmipkit::client::Pool;
use kmipkit::jws::{JwsKey, jwk_set};
use kmipkit::signing::SigningKey;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, PaddingMethod,
    RecommendedCurve,
};
use openssl::pkey::PKey;
use openssl::ssl::{SslConnector, SslMethod};
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509, X509Req};
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme, StreamOwned};

use crate::harness::{Area, Checked, Fail, Session, ensure};
use crate::{kit, local};

const MESSAGE: &[u8] = b"signed by a key that never leaves the KMS";
const NEEDS: &[&str] = &["Create Key Pair", "Get", "Sign"];
const SHA256: Option<HashingAlgorithm> = Some(HashingAlgorithm::Sha256);

pub fn run(s: &mut Session) {
    changed_keys(s);
    signatures(s);
    decryption(s);
    certificate_request(s);
    tls(s);
}

/// A pair of the server, by the names a program has of it.
fn pair(
    s: &mut Session,
    algorithm: CryptographicAlgorithm,
    bits: i32,
    [private, public]: [CryptographicUsageMask; 2],
) -> Checked<(String, String)> {
    let curve = (algorithm == CryptographicAlgorithm::Ec).then(|| RecommendedCurve::P256.into());
    let (private, public) = kit::key_pair(s, algorithm, Some(bits), curve, private, public)?;
    Ok((private.to_string(), public.to_string()))
}

/// A pair that signs, as the library gives it.
fn signer(s: &mut Session, algorithm: CryptographicAlgorithm, bits: i32) -> Checked<SigningKey> {
    let usage = [CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY];
    let (private, public) = pair(s, algorithm, bits, usage)?;
    let read = SigningKey::read(s.client()?, &private, &public);
    s.keep(read)
        .map_err(|error| Session::fail("Read the public key", error))
}

fn sign(
    s: &mut Session,
    key: &SigningKey,
    hash: Option<HashingAlgorithm>,
    padding: Option<PaddingMethod>,
    message: &[u8],
) -> Checked<Vec<u8>> {
    let signed = key.sign(s.client()?, hash, padding, message);
    s.keep(signed).map_err(|error| Session::fail("Sign", error))
}

fn changed_keys(s: &mut Session) {
    // [signing-tokens/the-old-key-and-the-new-one-after]
    // Of two pairs, before and after a change, both public keys are in one JWK Set, each with its
    // own `kid`, and verify the tokens of theirs.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(41 bytes)"/>
    //   </RequestPayload>
    s.check_if(
        Area::Tokens,
        "JWK Set: the old key and the new one after a change",
        "two pairs of P-256, ES256",
        "Create Key Pair; Activate; Get the public key; Sign (for each pair)",
        NEEDS,
        |s| {
            let mut keys = Vec::new();
            for _ in 0..2 {
                let usage = [CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY];
                let (private, public) = pair(s, CryptographicAlgorithm::Ec, 256, usage)?;
                let read = JwsKey::read(s.client()?, &public, Some("ES256"));
                let key = s.keep(read);
                let key = key.map_err(|error| Session::fail("Read the public key", error))?;
                let signed = key.sign(s.client()?, &private, MESSAGE);
                s.keep(signed)
                    .map_err(|error| Session::fail("Sign", error))?;
                keys.push(key);
            }
            let [old, new] = &keys[..] else {
                unreachable!("two keys were read");
            };
            ensure(old.kid() != new.kid(), || {
                "the two keys have the same kid".into()
            })?;
            // Who verifies finds each by its kid, and the same one twice is there
            // once.
            let expected = format!("{{\"keys\":[{},{}]}}", old.jwk(), new.jwk());
            ensure(jwk_set([old, new, old]) == expected, || {
                "the set has not the two keys, once each".into()
            })
        },
    );
}

fn signatures(s: &mut Session) {
    for (row, algorithm, bits, paddings) in [
        (
            "Platform key: RSA, PKCS#1 v1.5 and PSS",
            CryptographicAlgorithm::Rsa,
            2048,
            &[Some(PaddingMethod::Pkcs1V1_5), Some(PaddingMethod::Pss)][..],
        ),
        (
            "Platform key: EC P-256",
            CryptographicAlgorithm::Ec,
            256,
            &[None],
        ),
    ] {
        // [signing-platform-keys/a-message]
        // A key of the KMS signs as a private key of the platform does: OpenSSL verifies the
        // signature with the public key.
        // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
        // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
        // CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(41 bytes)"/>
        //   </RequestPayload>
        s.check_if(
            Area::PlatformKeys,
            row,
            "a message, with SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (Data)",
            NEEDS,
            |s| {
                let key = signer(s, algorithm, bits)?;
                for padding in paddings {
                    sign(s, &key, SHA256, *padding, MESSAGE)?;
                }
                Ok(())
            },
        );
        // [signing-platform-keys/a-digest]
        // The same with a digest that the program computed: the server does not hash it again.
        // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
        // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
        // CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <DigestedData type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check_if(
            Area::PlatformKeys,
            row,
            "a digest made here, of SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (Digested Data)",
            NEEDS,
            |s| {
                let key = signer(s, algorithm, bits)?;
                let digest = local::hashed(HashingAlgorithm::Sha256, MESSAGE).expect("SHA-256");
                for padding in paddings {
                    let hash = HashingAlgorithm::Sha256;
                    let signed = key.sign_digest(s.client()?, hash, *padding, &digest);
                    s.keep(signed)
                        .map_err(|error| Session::fail("Sign a digest", error))?;
                }
                Ok(())
            },
        );
    }
    // [signing-platform-keys/ed25519]
    // An Ed25519 key of the KMS signs as a private key of the platform does: OpenSSL verifies the
    // signature with the public key.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Data type="ByteString" value="(41 bytes)"/>
    //   </RequestPayload>
    s.check_if(
        Area::PlatformKeys,
        "Platform key: Ed25519",
        "a message",
        "Create Key Pair; Activate; Get the public key; Sign (Data)",
        NEEDS,
        |s| {
            let key = signer(s, CryptographicAlgorithm::Ed25519, 256)?;
            sign(s, &key, None, None, MESSAGE).map(drop)
        },
    );
}

fn decryption(s: &mut Session) {
    // [signing-platform-keys/decrypts-rsa-oaep]
    // A key of the KMS decrypts, as a private key of the platform does, what OpenSSL encrypted with
    // the public one.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="OAEP"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(bytes)"/>
    //   </RequestPayload>
    s.check_if(
        Area::PlatformKeys,
        "Platform key: decrypts RSA-OAEP",
        "SHA-256, of what OpenSSL encrypted here with the public key",
        "Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt",
        &["Create Key Pair", "Get", "Decrypt"],
        |s| {
            let usage = [
                CryptographicUsageMask::DECRYPT,
                CryptographicUsageMask::ENCRYPT,
            ];
            let (private, public) = pair(s, CryptographicAlgorithm::Rsa, 2048, usage)?;
            let read = SigningKey::read(s.client()?, &private, &public);
            let key = s.keep(read);
            let key = key.map_err(|error| Session::fail("Read the public key", error))?;
            let public = local::ok(PKey::public_key_from_der(key.public_key_der()))?;
            let hash = HashingAlgorithm::Sha256;
            let encrypted = local::ok(local::rsa_encrypt(&public, Some(hash), MESSAGE))?;
            let opened = key.decrypt(s.client()?, hash, None, &encrypted);
            let opened = s.keep(opened);
            let opened = opened.map_err(|error| Session::fail("Decrypt", error))?;
            ensure(opened[..] == *MESSAGE, || {
                "Decrypt gave something else than what was encrypted".into()
            })
        },
    );
}

fn certificate_request(s: &mut Session) {
    // [signing-platform-keys/a-certificate-request]
    // A key of the KMS signs a certificate request, and OpenSSL verifies it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(bytes)"/>
    //   </RequestPayload>
    s.check_if(
        Area::PlatformKeys,
        "Platform key: a certificate request",
        "PKCS#10 of a P-256 key, with SHA-256",
        "Create Key Pair; Activate; Get the public key; Sign (what the request signs)",
        NEEDS,
        |s| {
            let common_name = s.name();
            let key = signer(s, CryptographicAlgorithm::Ec, 256)?;
            let public = local::ok(PKey::public_key_from_der(key.public_key_der()))?;
            let (to_sign, algorithm) = local::ok(local::request_to_sign(&public, &common_name))?;
            let signature = sign(s, &key, SHA256, None, &to_sign)?;
            let request = local::signed_request(&to_sign, &algorithm, &signature);
            let request = local::ok(X509Req::from_der(&request))?;
            ensure(local::ok(request.verify(&public))?, || {
                "OpenSSL does not accept the request".into()
            })
        },
    );
}

// --- TLS -------------------------------------------------------------------------------

/// What the server of the check says to who connects.
const HELLO: &str = "hello, signed by the KMS";

/// A pair of the KMS as rustls wants a key: what
/// crates/kmipkit/examples/tls_key.rs has, for a P-256 key.
#[derive(Debug, Clone)]
struct KmsKey {
    pool: Pool,
    key: Arc<SigningKey>,
}

impl rustls::sign::SigningKey for KmsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        let ours = offered.contains(&rustls::sign::Signer::scheme(self));
        ours.then(|| Box::new(self.clone()) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl rustls::sign::Signer for KmsKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut client = self.pool.acquire();
        let signed = client
            .as_mut()
            .map_err(|error| error.to_string())
            .and_then(|client| {
                let signed = self.key.sign(client, SHA256, None, message);
                signed.map_err(|error| error.to_string())
            });
        signed.map_err(rustls::Error::General)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

fn tls(s: &mut Session) {
    // [signing-platform-keys/a-tls-server]
    // A TLS server on this machine, whose key does not leave the KMS, ends its handshake with a
    // client.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(bytes)"/>
    //   </RequestPayload>
    s.check_if(
        Area::PlatformKeys,
        "Platform key: a TLS server",
        "TLS 1.3 on this machine, with a P-256 key",
        "Create Key Pair; Activate; Get the public key; Sign (in the handshake)",
        NEEDS,
        |s| {
            s.note("the TLS server is of rustls");
            let key = Arc::new(signer(s, CryptographicAlgorithm::Ec, 256)?);
            let public = local::ok(PKey::public_key_from_der(key.public_key_der()))?;
            let certificate = local::ok(local::certificate_for(&public, "localhost"))?;
            let pool = s
                .builder()
                .pool(1)
                .map_err(|error| Session::fail("make the pool", error))?;
            let answer = handshake(certificate, KmsKey { pool, key })?;
            ensure(answer == HELLO, || {
                format!("the TLS server says {answer:?}")
            })
        },
    );
}

/// Serves one connection with `key`, and connects to it with OpenSSL.
fn handshake(certificate: X509, key: KmsKey) -> Checked<String> {
    let chain = vec![CertificateDer::from(local::ok(certificate.to_der())?)];
    let resolver = SingleCertAndKey::from(CertifiedKey::new(chain, Arc::new(key)));
    #[allow(deprecated)] // it has no post-quantum key exchange, and needs none
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Fail::wrong(format!("the TLS of this program: {error}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    let listener = local::io(TcpListener::bind("127.0.0.1:0"))?;
    let address = local::io(listener.local_addr())?;
    let serve = move || -> std::io::Result<()> {
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(60)))?;
        let connection = ServerConnection::new(Arc::new(config)).map_err(std::io::Error::other)?;
        let mut stream = StreamOwned::new(connection, socket);
        stream.write_all(HELLO.as_bytes())?;
        stream.conn.send_close_notify();
        stream.flush()
    };
    let mut trust = local::ok(SslConnector::builder(SslMethod::tls_client()))?;
    let store = trust.cert_store_mut();
    local::ok(store.add_cert(certificate))?;
    // This certificate is enough, without that of its authority.
    local::ok(store.set_flags(X509VerifyFlags::PARTIAL_CHAIN))?;
    let trust = trust.build();
    let socket = local::io(TcpStream::connect(address))?;
    let server = std::thread::spawn(serve);
    let asked = trust.connect("localhost", socket).map(|mut stream| {
        let mut answer = String::new();
        let read = stream.read_to_string(&mut answer);
        read.map(|_| answer)
    });
    // Why the KMS did not sign is in the error of the server.
    if let Err(error) = server.join().expect("the server does not panic") {
        return Err(Fail::wrong(format!("the TLS server: {error}")));
    }
    match asked {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(error)) => Err(Fail::wrong(format!("reading from the TLS server: {error}"))),
        Err(error) => Err(Fail::wrong(format!("the handshake: {error}"))),
    }
}
