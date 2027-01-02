"""A key of the KMS as the private key that the package `cryptography` signs
and decrypts with (docs/platform-keys.md), and the keys of tokens over a change
(docs/jwt.md). The library verifies each signature with the public key before
it gives it, so one that arrives is right.

The counterpart of verifications/runners/rust/src/checks/signing.rs: the same checks,
in the same order, with the same rows and texts. The module `ssl` takes no such
key: the TLS server has it through the PKCS#11 module, in another process.
"""

from __future__ import annotations

import base64
import os
import socket
import ssl
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from kmipkit import JwsKey, KmipError, Pool
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    HashingAlgorithm,
    RecommendedCurve,
)
from kmipkit.cryptography import private_key
from kmipkit.jws import jwk_set

from .. import kit, local
from ..catalogue import Area
from ..harness import Session, Way, version_label
from ..options import option, profile
from .envelope import Stop, checked, ensure, need, step

MESSAGE = b"signed by a key that never leaves the KMS"
NEEDS = ("Create Key Pair", "Get", "Sign")
SHA_256 = hashes.SHA256()
SIGNS = (CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY)
DECRYPTS = (CryptographicUsageMask.DECRYPT, CryptographicUsageMask.ENCRYPT)


@contextmanager
def named(s: Session, name: str) -> Iterator[None]:
    """A step that goes through the pool of the key, called so if it fails."""
    try:
        yield
    except KmipError as error:
        s.fail_step(name, error)
        raise Stop from None


def pair(s: Session, algorithm: int, bits: int, usage: tuple[int, int] = SIGNS) -> tuple[str, str]:
    """A pair of the server: the private key and the public one."""
    curve = RecommendedCurve.P_256 if algorithm == CryptographicAlgorithm.EC else 0
    return need(kit.key_pair(s, algorithm, bits, curve, *usage))


@contextmanager
def platform_key(
    s: Session, algorithm: int, bits: int, usage: tuple[int, int] = SIGNS
) -> Iterator[Any]:
    """A pair of the server, as the class of `cryptography` for its kind."""
    private, public = pair(s, algorithm, bits, usage)
    with named(s, "connect"):
        pool = Pool(s.options(), 1)
    with pool:
        with named(s, "Read the public key"):
            key = private_key(pool, private, public)
        yield key


# ---- Tokens ------------------------------------------------------------------------


def _changed_keys(s: Session) -> None:
    keys: list[JwsKey] = []
    for _ in range(2):
        private, public = pair(s, CryptographicAlgorithm.EC, 256)
        key = step(s, "Read the public key", partial(JwsKey, public_key=public, algorithm="ES256"))
        step(s, "Sign", partial(key.sign, private_key=private, signing_input=MESSAGE))
        keys.append(key)
    old, new = keys
    ensure(s, old.kid != new.kid, "the two keys have the same kid")
    # Who verifies finds each by its kid, and the same one twice is there once.
    expected = f'{{"keys":[{old.jwk},{new.jwk}]}}'
    ensure(s, jwk_set([old, new, old]) == expected, "the set has not the two keys, once each")


# ---- Signatures and what they sign --------------------------------------------------


def _signature(algorithm: int, bits: int, digested: bool) -> Callable[[Session], None]:
    def body(s: Session) -> None:
        its: Any = utils.Prehashed(SHA_256) if digested else SHA_256
        given = need(local.hashed(HashingAlgorithm.SHA_256, MESSAGE)) if digested else MESSAGE
        ways: tuple[tuple[Any, ...], ...] = ((ec.ECDSA(its),),)
        if algorithm == CryptographicAlgorithm.RSA:
            pss = padding.PSS(padding.MGF1(SHA_256), padding.PSS.DIGEST_LENGTH)
            ways = ((padding.PKCS1v15(), its), (pss, its))
        elif algorithm == CryptographicAlgorithm.ED25519:
            ways = ((),)
        with platform_key(s, algorithm, bits) as key:
            for way in ways:
                with named(s, "Sign a digest" if digested else "Sign"):
                    key.sign(given, *way)

    return body


def _decrypts(s: Session) -> None:
    with platform_key(s, CryptographicAlgorithm.RSA, 2048, DECRYPTS) as key:
        public: rsa.RSAPublicKey = key.public_key()
        encrypted = need(local.ok(s, local.rsa_encrypt(public, HashingAlgorithm.SHA_256, MESSAGE)))
        with named(s, "Decrypt"):
            opened = key.decrypt(encrypted, padding.OAEP(padding.MGF1(SHA_256), SHA_256, None))
        ensure(s, opened == MESSAGE, "Decrypt gave something else than what was encrypted")


def _certificate_request(s: Session) -> None:
    name = s.new_name()
    with platform_key(s, CryptographicAlgorithm.EC, 256) as key:
        with named(s, "Sign"):
            der = need(local.ok(s, local.certificate_request(key, name)))
        request = x509.load_der_x509_csr(der)
        ensure(s, request.is_signature_valid, "OpenSSL does not accept the request")


# ---- TLS ---------------------------------------------------------------------------

# What the server of the check says to who connects.
HELLO = "hello, signed by the KMS"

# The server: a process of its own, since OpenSSL reads its configuration once. It
# serves one connection, and says its port.
_SERVER = """
import contextlib, socket, ssl, sys
certificate, key, hello = sys.argv[1:]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(certificate, key)
listener = socket.create_server(("127.0.0.1", 0))
listener.settimeout(60)
print(listener.getsockname()[1], flush=True)
connection = listener.accept()[0]
connection.settimeout(60)
with context.wrap_socket(connection, server_side=True) as stream:
    stream.sendall(hello.encode())
    # Who connects may close at once.
    with contextlib.suppress(OSError):
        stream.unwrap()
"""

_OPENSSL = """openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
kmipkit = kmipkit_sect
[default_sect]
activate = 1
[kmipkit_sect]
module = {}
activate = 1
keys = *
"""


# The flexible way of `transport_options`, as the profile file that the module takes.
_FLEXIBLE = (
    "format: 1\nproduct: flexible\nversions: [1.0.0]\nsource: harness.py\nsettings:\n"
    + "".join(
        f"  - setting: {setting}\n    value: {value}\n    since: 1.0.0\n    note:\n"
        "      date: 2026-12-27\n      change: the flexible way\n      reason: the standard way failed\n"
        "      standard: both are valid\n      evidence: none\n"
        for setting, value in (
            ("enumeration_names", "hexadecimal"),
            ("mask_names", "number"),
            ("unreadable_attributes", "keep"),
        )
    )
)


def _der(tag: int, held: bytes) -> bytes:
    size = len(held)
    if size < 0x80:
        return bytes([tag, size]) + held
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + held


def _address_of(private: str) -> str:
    """The PEM file that has the address of a key in place of the key
    (docs/pkcs11.md)."""
    address = f"pkcs11:token=default;id={quote(private, safe='')};type=private"
    held = _der(0x1A, b"PKCS#11 Provider URI v1.0") + _der(0x0C, address.encode())
    label = "PKCS#11 PROVIDER URI"
    body = base64.encodebytes(_der(0x30, held)).decode()
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


def _configuration(s: Session, write: Callable[[str, str], str]) -> str:
    """How the module connects: as this check does."""
    options = s.options()
    settings = {
        "host": options.host,
        "port": options.port,
        "ca": options.ca_file,
        "cert": options.certificate_file,
        "key": options.key_file,
        "server-name": options.server_name,
        "transport": s.config.transport.name.lower().replace("_", "-"),
        "kmip-version": version_label(s.version),
    }
    if options.username is not None:
        settings["username"] = options.username
        settings["password-file"] = write("password", options.password or "")
    if s.way is Way.FLEXIBLE:
        chosen = profile()
        if chosen is None:
            settings["profile-file"] = write("profile.yaml", _FLEXIBLE)
            settings["profile"] = "flexible 1.0.0"
        else:
            settings["profile-file"] = option("profile")
            settings["profile"] = f"{chosen.product} {chosen.version}"
    lines = [f'    {name}: "{value}"' for name, value in settings.items() if value]
    if options.insecure_skip_verification:
        lines.append("    insecure: true")
    if options.allow_common_name:
        lines.append("    allow-common-name: true")
    return "\n".join(["servers:", "  default:", *lines, ""])


def _tls(s: Session) -> None:
    if option("pkcs12") is not None:
        s.fail_not_run("the PKCS#11 module takes --cert and --key, and not --pkcs12")
        raise Stop
    s.note(f"the TLS of the module ssl ({ssl.OPENSSL_VERSION}), with the PKCS#11 module")
    private, public = pair(s, CryptographicAlgorithm.EC, 256)
    with Pool(s.options(), 1) as pool, named(s, "Read the public key"):
        certificate = local.certificate_for(
            private_key(pool, private, public).public_key(), "localhost"
        )
    with tempfile.TemporaryDirectory() as folder:

        def write(name: str, text: str) -> str:
            path = Path(folder, name)
            path.touch(0o600)
            path.write_text(text, encoding="utf-8")
            return str(path)

        module = str(Path(option("pkcs11-module") or "").resolve()).replace("\\", "/")
        environment = {
            **os.environ,
            "KMIP_CONFIG": write("config.yaml", _configuration(s, write)),
            "OPENSSL_CONF": write("openssl.cnf", _OPENSSL.format(module)),
        }
        web = write("web.pem", certificate.decode()), write("web.key", _address_of(private))
        server = subprocess.Popen(
            [sys.executable, "-c", _SERVER, *web, HELLO],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with server:
            try:
                answer = _ask(server, certificate.decode())
                why = server.communicate(timeout=60)[1]
            finally:
                server.kill()
    # Why the KMS did not sign is in the error of the server.
    if server.returncode != 0:
        last = why.strip().splitlines()[-1:] or ["it does not say why"]
        s.fail_wrong(f"the TLS server: {last[0]}")
        raise Stop
    ensure(s, answer == HELLO, f"the TLS server says {answer!r}")


def _ask(server: subprocess.Popen[str], certificate: str) -> str:
    """What the server says to who connects, or why it could not be asked."""
    assert server.stdout is not None
    port = server.stdout.readline()
    if not port:
        return "nothing: it did not start"
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trust.load_verify_locations(cadata=certificate)
    # This certificate is enough, without that of its authority.
    trust.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    try:
        with (
            socket.create_connection(("127.0.0.1", int(port)), 60) as connection,
            trust.wrap_socket(connection, server_hostname="localhost") as stream,
        ):
            answer = b""
            while part := stream.recv(1024):
                answer += part
            return answer.decode()
    except OSError as error:
        return f"nothing: {error}"


def run(s: Session) -> None:
    # [signing-tokens/the-old-key-and-the-new-one-after]
    # Of two pairs, before and after a change, both public keys are in one JWK Set, each with its
    # own `kid`, and verify the tokens of theirs.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(41 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.TOKENS,
        "JWK Set: the old key and the new one after a change",
        "two pairs of P-256, ES256",
        "Create Key Pair; Activate; Get the public key; Sign (for each pair)",
        checked(_changed_keys),
        needs=NEEDS,
    )
    for row, algorithm, bits in (
        ("Platform key: RSA, PKCS#1 v1.5 and PSS", CryptographicAlgorithm.RSA, 2048),
        ("Platform key: EC P-256", CryptographicAlgorithm.EC, 256),
    ):
        # [signing-platform-keys/a-message]
        # A key of the KMS signs as a private key of the platform does: OpenSSL verifies the
        # signature with the public key.
        # It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
        # It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
        # CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
        #   <Operation type="Enumeration" value="Sign"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(41 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.PLATFORM_KEYS,
            row,
            "a message, with SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (Data)",
            checked(_signature(algorithm, bits, digested=False)),
            needs=NEEDS,
        )
        # [signing-platform-keys/a-digest]
        # The same with a digest that the program computed: the server does not hash it again.
        # It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
        # It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
        # CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
        #   <Operation type="Enumeration" value="Sign"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #     </CryptographicParameters>
        #     <DigestedData type="ByteString" value="(32 bytes)"/>
        #   </RequestPayload>
        s.check(
            Area.PLATFORM_KEYS,
            row,
            "a digest made here, of SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (Digested Data)",
            checked(_signature(algorithm, bits, digested=True)),
            needs=NEEDS,
        )
    # [signing-platform-keys/ed25519]
    # An Ed25519 key of the KMS signs as a private key of the platform does: OpenSSL verifies the
    # signature with the public key.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <Data type="ByteString" value="(41 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.PLATFORM_KEYS,
        "Platform key: Ed25519",
        "a message",
        "Create Key Pair; Activate; Get the public key; Sign (Data)",
        checked(_signature(CryptographicAlgorithm.ED25519, 256, digested=False)),
        needs=NEEDS,
    )
    # [signing-platform-keys/decrypts-rsa-oaep]
    # A key of the KMS decrypts, as a private key of the platform does, what OpenSSL encrypted with
    # the public one.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Decrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="OAEP"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <MaskGenerator type="Enumeration" value="MGF1"/>
    #       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.PLATFORM_KEYS,
        "Platform key: decrypts RSA-OAEP",
        "SHA-256, of what OpenSSL encrypted here with the public key",
        "Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt",
        checked(_decrypts),
        needs=("Create Key Pair", "Get", "Decrypt"),
    )
    # [signing-platform-keys/a-certificate-request]
    # A key of the KMS signs a certificate request, and OpenSSL verifies it.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.PLATFORM_KEYS,
        "Platform key: a certificate request",
        "PKCS#10 of a P-256 key, with SHA-256",
        "Create Key Pair; Activate; Get the public key; Sign (what the request signs)",
        checked(_certificate_request),
        needs=NEEDS,
    )
    # [signing-platform-keys/a-tls-server]
    # A TLS server on this machine, whose key does not leave the KMS, ends its handshake with a
    # client.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.PLATFORM_KEYS,
        "Platform key: a TLS server",
        "TLS 1.3 on this machine, with a P-256 key",
        "Create Key Pair; Activate; Get the public key; Sign (in the handshake)",
        checked(_tls),
        needs=("--pkcs11-module", *NEEDS),
    )
