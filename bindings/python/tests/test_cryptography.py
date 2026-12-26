"""The keys of the KMS as `cryptography` wants them (docs/python/platform-keys.md),
verified by `cryptography` itself."""

from __future__ import annotations

import copy
import datetime
import hashlib
import pickle
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from cryptography.hazmat.primitives.serialization import pkcs7

import kmipkit._library
from kmipkit import ConfigurationError, InvalidResponse, Pool
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask
from kmipkit.cryptography import private_key

from .conftest import ROOT, Servers
from .test_docs import environment, run
from .test_envelope import options

HASHES = [hashes.SHA256(), hashes.SHA384(), hashes.SHA512()]
MESSAGES = [b"", b"a message", bytes((1 << 20) + 1)]
NAME = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "web.example.com")])


@pytest.fixture
def pool(servers: Servers) -> Iterator[Pool]:
    given = options(servers)
    given.port = servers.signing()[0]
    with Pool(given, 4) as made:
        yield made


def pair(pool: Pool, algorithm: int, length: int = 256) -> tuple[str, str]:
    with pool.get() as client:
        made = client.create_key_pair(
            algorithm,
            length,
            usage=(
                CryptographicUsageMask.SIGN | CryptographicUsageMask.DECRYPT,
                CryptographicUsageMask.VERIFY | CryptographicUsageMask.ENCRYPT,
            ),
        )
        client.activate(str(made.private_key_unique_identifier))
        return str(made.private_key_unique_identifier), str(made.public_key_unique_identifier)


def rsa_key(pool: Pool) -> rsa.RSAPrivateKey:
    key = private_key(pool, *pair(pool, CryptographicAlgorithm.RSA, 2048))
    assert isinstance(key, rsa.RSAPrivateKey)
    return key


def ec_key(pool: Pool, length: int = 256) -> ec.EllipticCurvePrivateKey:
    key = private_key(pool, *pair(pool, CryptographicAlgorithm.EC, length))
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key


def ed25519_key(pool: Pool) -> ed25519.Ed25519PrivateKey:
    key = private_key(pool, *pair(pool, CryptographicAlgorithm.ED25519))
    assert isinstance(key, ed25519.Ed25519PrivateKey)
    return key


def test_rsa_signs_messages_and_digests(pool: Pool) -> None:
    key = rsa_key(pool)
    assert key.key_size == 2048
    for algorithm in HASHES:
        pss = padding.PSS(padding.MGF1(algorithm), padding.PSS.DIGEST_LENGTH)
        for padded in (padding.PKCS1v15(), pss):
            for message in MESSAGES:
                key.public_key().verify(
                    key.sign(message, padded, algorithm), message, padded, algorithm
                )
            digest = hashlib.new(algorithm.name, b"a message").digest()
            signature = key.sign(digest, padded, utils.Prehashed(algorithm))
            key.public_key().verify(signature, b"a message", padded, algorithm)


@pytest.mark.parametrize("length", [256, 384, 521])
def test_ecdsa_signs_messages_and_digests(pool: Pool, length: int) -> None:
    key = ec_key(pool, length)
    assert key.key_size == key.curve.key_size == length
    for algorithm in HASHES:
        for message in MESSAGES:
            signature = key.sign(message, ec.ECDSA(algorithm))
            key.public_key().verify(signature, message, ec.ECDSA(algorithm))
        digest = hashlib.new(algorithm.name, b"a message").digest()
        signature = key.sign(digest, ec.ECDSA(utils.Prehashed(algorithm)))
        key.public_key().verify(signature, b"a message", ec.ECDSA(algorithm))


def test_a_key_says_the_identifier_of_the_private_one(pool: Pool) -> None:
    for algorithm, length in (
        (CryptographicAlgorithm.RSA, 2048),
        (CryptographicAlgorithm.EC, 256),
        (CryptographicAlgorithm.ED25519, 256),
    ):
        private, public = pair(pool, algorithm, length)
        assert private_key(pool, private, public).private_key_id == private


def test_ed25519_signs(pool: Pool) -> None:
    key = ed25519_key(pool)
    key.public_key().verify(key.sign(b"a message"), b"a message")


def test_rsa_decrypts_with_oaep_only(pool: Pool) -> None:
    key = rsa_key(pool)
    sha1, sha256 = hashes.SHA1(), hashes.SHA256()
    # The last one, with another hash in the mask.
    for algorithm, mask in ((sha1, sha1), (sha256, sha256), (sha256, sha1)):
        oaep = padding.OAEP(padding.MGF1(mask), algorithm, None)
        assert key.decrypt(key.public_key().encrypt(b"a data key", oaep), oaep) == b"a data key"
    labelled = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), b"label")
    for refused in (padding.PKCS1v15(), labelled):
        with pytest.raises(ConfigurationError):
            key.decrypt(bytes(256), refused)
    # 256 would be as many zero bytes.
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    for wrong in (256, None):
        with pytest.raises(TypeError, match="ciphertext"):
            key.decrypt(wrong, oaep)  # type: ignore[arg-type]


def test_what_would_not_verify_is_refused(pool: Pool) -> None:
    rsa_, ec_, ed = rsa_key(pool), ec_key(pool), ed25519_key(pool)
    sha256, prehashed = hashes.SHA256(), utils.Prehashed(hashes.SHA3_256())
    pss = padding.PSS(padding.MGF1(sha256), padding.PSS.MAX_LENGTH)
    other_mask = padding.PSS(padding.MGF1(hashes.SHA1()), 32)
    refused: list[Callable[[], Any]] = [
        lambda: rsa_.sign(b"m", pss, sha256),
        lambda: rsa_.sign(b"m", other_mask, sha256),
        lambda: rsa_.sign(b"m", padding.PKCS1v15(), hashes.SHA1()),
        lambda: rsa_.sign(bytes(32), padding.PKCS1v15(), prehashed),
        lambda: rsa_.sign(bytes(31), padding.PKCS1v15(), utils.Prehashed(sha256)),
        lambda: ec_.sign(b"m", ec.ECDSA(sha256, deterministic_signing=True)),
        lambda: ec_.exchange(ec.ECDH(), ec_.public_key()),
        rsa_.private_numbers,
        ec_.private_numbers,
        ed.private_bytes_raw,
        lambda: ec_.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        lambda: pickle.dumps(ed),
    ]
    for call in refused:
        with pytest.raises(ConfigurationError) as error:
            call()
        assert error.value.nothing_was_sent
    assert copy.copy(ec_) is ec_
    assert copy.deepcopy(ec_) is ec_

    (private, public), (other, _) = (pair(pool, CryptographicAlgorithm.EC, 256) for _ in "ab")
    with pytest.raises(ConfigurationError, match="Private Key"):
        private_key(pool, private, private)
    wrong = private_key(pool, other, public)
    assert isinstance(wrong, ec.EllipticCurvePrivateKey)
    with pytest.raises(InvalidResponse):
        wrong.sign(b"m", ec.ECDSA(sha256))


def test_requests_certificates_and_pkcs7_are_signed_by_the_kms(pool: Pool) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH)
    for key, algorithm, padded in (
        (rsa_key(pool), hashes.SHA256(), None),
        (rsa_key(pool), hashes.SHA256(), pss),
        (ec_key(pool), hashes.SHA256(), None),
        (ed25519_key(pool), None, None),
    ):
        request = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(NAME)
            .sign(key, algorithm, rsa_padding=padded)
        )
        assert request.is_signature_valid
        certificate = (
            x509.CertificateBuilder()
            .subject_name(request.subject)
            .issuer_name(NAME)
            .public_key(request.public_key())
            .serial_number(1)
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, algorithm, rsa_padding=padded)
        )
        certificate.verify_directly_issued_by(certificate)
        if algorithm is not None and not isinstance(key, ed25519.Ed25519PrivateKey):
            signed = (
                pkcs7.PKCS7SignatureBuilder()
                .set_data(b"a file")
                .add_signer(certificate, key, algorithm)
                .sign(serialization.Encoding.DER, [])
            )
            assert b"a file" in signed


def test_many_threads_sign_with_one_key(pool: Pool) -> None:
    key = ec_key(pool)

    def sign(number: int) -> None:
        message = str(number).encode()
        signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
        key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))

    with ThreadPoolExecutor(20) as threads:
        list(threads.map(sign, range(60)))


def test_rsa_signs_with_a_cryptography_without_no_digest_info(
    pool: Pool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(utils, "NoDigestInfo", raising=False)
    key = rsa_key(pool)
    signature = key.sign(b"a message", padding.PKCS1v15(), hashes.SHA256())
    key.public_key().verify(signature, b"a message", padding.PKCS1v15(), hashes.SHA256())


def test_an_older_library_says_so(pool: Pool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kmipkit._library, "_missing", {"1.3.0"})
    with pytest.raises(NotImplementedError, match=r"1\.3\.0"):
        private_key(pool, "id", "id")


def test_the_example(servers: Servers) -> None:
    port, before = servers.signing()
    page = (ROOT / "docs" / "python" / "platform-keys.md").read_text(encoding="utf-8")
    shown = page.split("<!-- output: signing_key -->\n```text\n")[1].split("```")[0]
    assert run(["examples/signing_key.py"], environment(servers.ca.parent, port)) == shown
    assert servers.signing() == (port, before), "it leaves nothing"
