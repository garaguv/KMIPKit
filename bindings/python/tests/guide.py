"""What the guide (docs/python.md and docs/python/) shows running.

Each part is the code between a line `# [name]` and a line `# [/name]`; a
page shows it after `<!-- python-example: bindings/python/tests/guide.py#name -->`,
and what it printed after `<!-- python-output: guide#name -->`.
tests/test_docs.py runs this program against the test servers and checks
both: the code the guide shows is this code, and what it says it prints is
what it printed.

    python guide.py <directory of the certificates> <TLS port> <HTTPS port>

Before what each part prints, the program prints a line `[name]`. The parts
use `options`, the settings of a client of the TLS test server, and
`directory`, where its certificates are. The environment variable
KMIP_UNREADABLE_PORT is the port of the test server whose answers cannot be
read (`kmipkit-test-server --unreadable`); without it, the part that needs
it prints nothing.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import traceback
from collections.abc import Callable
from pathlib import Path

from kmipkit import (
    AsyncPool,
    Attributes,
    Call,
    Client,
    ClosedError,
    CryptographicParameters,
    Event,
    Fill,
    Handler,
    Id,
    InvalidResponse,
    Item,
    KeyBlock,
    KmipError,
    KmipLibraryError,
    KmipServerError,
    Options,
    Pool,
    Profile,
    Refusal,
    Refuse,
    Refused,
    Send,
    ServerError,
    Settings,
    SymmetricKey,
    Verdict,
    mask_describe,
    operations,
    respond,
    value_name,
)
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Encoding,
    EventKind,
    HashingAlgorithm,
    ItemType,
    KeyFormatType,
    KeyPurpose,
    MaskGenerator,
    MaskNames,
    ObjectType,
    Operation,
    PaddingMethod,
    PutFunction,
    ResultReason,
    ResultStatus,
    Tag,
    Version,
)
from kmipkit.operations import PutRequest

PARTS: list[tuple[str, Callable[[], None]]] = []


def part(function: Callable[[], None]) -> Callable[[], None]:
    """Registers a part, named after its function (`_` as `-`)."""
    PARTS.append((function.__name__.strip("_").replace("_", "-"), function))
    return function


# Set by main(): the settings of a client of the TLS test server, where the
# certificates are, the port of the HTTPS server, and that of the server
# whose answers cannot be read.
options = Options(host="localhost")
directory = Path()
https_port = 0
unreadable_port = 0


def aes_attributes() -> Attributes:
    return (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    )


def failed(error: KmipError) -> None:
    """How the troubleshooting parts print an error: as `str` does."""
    print(error)


# ---------------------------------------------------------------------------
# Installing
# ---------------------------------------------------------------------------


@part
def _library_version() -> None:
    # [library-version]
    import kmipkit

    kmipkit.load_library()  # finds and loads the C library now, or raises OSError
    print("package", kmipkit.__version__, "library", kmipkit.library_version())
    # [/library-version]


def child(library: str, cwd: Path) -> None:
    """Imports the package in a new interpreter told to load `library`, and
    prints the last line it wrote: the OSError."""
    environment = dict(os.environ, KMIPKIT_LIBRARY=library)
    code = "import kmipkit; kmipkit.load_library()"
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=cwd,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    print(result.stderr.strip().splitlines()[-1])


@part
def _not_found() -> None:
    if sys.platform != "linux":
        return
    with tempfile.TemporaryDirectory() as empty:
        child("lib/libkmipkit_c.so", Path(empty))


@part
def _wrong_machine() -> None:
    if sys.platform != "linux":
        return
    # The start of the library, said to be for arm64 (EM_AARCH64): what an
    # x86-64 Python finds in a library built for another processor.
    import kmipkit

    with open(kmipkit.library_path(), "rb") as handle:
        header = bytearray(handle.read(4096))
    header[18:20] = (183).to_bytes(2, "little")
    with tempfile.TemporaryDirectory() as made:
        (Path(made) / "lib").mkdir()
        (Path(made) / "lib" / "libkmipkit_c.so").write_bytes(header)
        child("lib/libkmipkit_c.so", Path(made))


# ---------------------------------------------------------------------------
# How KMIP looks in Python
# ---------------------------------------------------------------------------


@part
def _items() -> None:
    # [items]
    parameters = Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.PADDING_METHOD, PaddingMethod.PSS),
        Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
        Item.integer(Tag.SALT_LENGTH, 32),
        Item.enumeration(Tag.MASK_GENERATOR, MaskGenerator.MGF1),
        Item.enumeration(Tag.MASK_GENERATOR_HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
    )
    salt = parameters.child(Tag.SALT_LENGTH)
    print(salt.get_integer() if salt is not None else None)  # 32
    for child in parameters:  # copies of the items inside
        print(child.tag.name if isinstance(child.tag, Tag) else child.tag, child.value)
    print(parameters.describe())  # names instead of numbers
    as_json = parameters.encode(Encoding.JSON)  # in any of the three encodings
    print(as_json.decode())
    assert Item.decode(as_json, Encoding.JSON) == parameters
    print(mask_describe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 12))
    # [/items]


@part
def _structures() -> None:
    # [structures]
    from kmipkit import RevocationReason
    from kmipkit.constants import HashingAlgorithm, MaskGenerator, RevocationReasonCode

    # The structures built most, from named fields: each gives the item a
    # request takes, the one Item.structure would make by hand.
    parameters = CryptographicParameters(
        padding_method=PaddingMethod.PSS,
        hashing_algorithm=HashingAlgorithm.SHA_256,
        salt_length=32,
        mask_generator=MaskGenerator.MGF1,
        mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
    )
    print(parameters.to_item().describe())
    reason = RevocationReason(RevocationReasonCode.KEY_COMPROMISE, "laptop lost")
    print(reason.to_item().describe())
    block = KeyBlock(KeyFormatType.RAW, os.urandom(32), CryptographicAlgorithm.AES, 256)
    print(block)  # the key material is left out
    print(SymmetricKey(block).to_item().describe())  # and a Byte String shows its size
    # [/structures]


@part
def _types() -> None:
    # [types]
    from kmipkit.constants import WrappingMethod
    from kmipkit.structures import KeyInformation, KeyWrappingSpecification

    # What `key_wrapping_specification` of a Get takes: the key wrapped with
    # AES Key Wrap by another key of the server.
    wrapping = KeyWrappingSpecification(
        wrapping_method=WrappingMethod.ENCRYPT,
        encryption_key_information=KeyInformation(
            unique_identifier="kek-1",
            cryptographic_parameters=CryptographicParameters(
                block_cipher_mode=BlockCipherMode.NISTKEYWRAP
            ),
        ),
    )
    item = wrapping.to_item()
    print(item.describe())
    read = KeyWrappingSpecification.from_item(item)
    assert read == wrapping and read.encryption_key_information is not None
    print(read.encryption_key_information.unique_identifier)
    # [/types]


@part
def _versions() -> None:
    # [versions]
    # A Protocol Version, as Discover Versions lists them, read as a Version.
    spoken = Item.protocol_version(Version.V2_1)
    version = spoken.get_protocol_version()
    print(version, repr(version), version == Version.V2_1)
    older = Item.protocol_version(0x0104).get_protocol_version()  # one the library does not speak
    print(older, repr(older))
    # [/versions]


@part
def _attributes() -> None:
    # [attributes]
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
        .add_name("backups")
        .add_text(Tag.OBJECT_GROUP, "finance")
    )
    print(attributes)
    print(len(attributes), Tag.OBJECT_GROUP in attributes, attributes.name)
    group = attributes.get(Tag.OBJECT_GROUP)
    print(group.get_text() if group is not None else None)
    algorithm = attributes.get(Tag.CRYPTOGRAPHIC_ALGORITHM)
    if algorithm is not None:
        print(value_name(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm.get_enumeration() or 0))
    # [/attributes]


# [recorder]
class Recorder:
    """A transport that answers nothing: for a client that only validates
    and previews."""

    def exchange(self, request: bytes) -> bytes:
        raise ConnectionError("this client only validates and previews")

    # [/recorder]


@part
def _offline() -> None:
    # [offline]
    # A client over a transport that sends nothing: every request can be
    # validated and previewed in the version given, without a server.
    client = Client.over(Recorder(), Version.V2_1)
    parameters = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        random_iv=True,  # the server makes the IV
    ).to_item()
    encrypt = operations.EncryptRequest(
        unique_identifier="key-1",
        cryptographic_parameters=parameters,
        data=b"the data",
    )
    client.validate_request(encrypt)
    print(client.preview_request(encrypt))
    client.close()
    # [/offline]


@part
def _vendors() -> None:
    # [vendors]
    from kmipkit import Naming, vendor_tag, vendor_value
    from kmipkit.vendors import Cosmian

    # A value Cosmian KMS adds to an enumeration of KMIP goes where the
    # standard values go; a tag of its own makes an item like any other.
    pair = operations.CreateKeyPairRequest(
        common_attributes=Attributes().add_enumeration(
            Tag.CRYPTOGRAPHIC_ALGORITHM, Cosmian.CryptographicAlgorithm.COVERCRYPT
        )
    )
    subject = Item.structure(
        Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
        Item.text(Tag.CERTIFICATE_SUBJECT_CN, "payments"),
    )
    with Client.over(Recorder(), Version.V2_1) as client:
        client.validate_request(pair)
        print(client.preview_request(pair).splitlines()[-1])  # a number: whose is it?
        client.add_vendor(Cosmian.PRODUCT)  # now the client knows
        print(client.preview_request(pair).splitlines()[-1])

    # In JSON, a vendor's tag is hexadecimal unless its names are asked for.
    print(subject.encode(Encoding.JSON).decode())
    by_name = Naming(vendors=[Cosmian.PRODUCT], vendor_names=True)
    print(subject.encode(Encoding.JSON, by_name).decode())
    # The numbers from the names the vendor writes, for a name read at run time.
    print(hex(vendor_tag("cosmian", "CertificateAttributes")))
    print(hex(vendor_value("Cosmian KMS", Tag.BLOCK_CIPHER_MODE, "GCMSIV")))
    # [/vendors]


@part
def _cosmian_certificate() -> None:
    # [cosmian-certificate]
    from kmipkit.vendors import Cosmian

    # The subject of the certificate Certify makes, as Cosmian KMS 5.30.0
    # reads it: its own structure, every field written, the empty ones too.
    subject = Cosmian.CertificateAttributes(
        subject_cn="payments.example.com", subject_o="Example", subject_c="ES"
    )
    item = subject.to_item()
    print(len(item), "fields:")
    print("\n".join(line.rstrip() for line in item.describe().splitlines()[:4]))
    attributes = Attributes().add_item(item)  # what client.certify(attributes=...) takes
    print(len(attributes))
    # [/cosmian-certificate]


# ---------------------------------------------------------------------------
# Connecting
# ---------------------------------------------------------------------------


@part
def _in_memory() -> None:
    ca = (directory / "ca.pem").read_bytes()
    certificate = (directory / "client.pem").read_bytes()
    key = (directory / "client.key").read_bytes()
    port = options.port
    # [in-memory]
    # Certificates and key from memory (a secret store, an environment
    # variable) instead of files: the PEM text, as bytes.
    settings = Options(
        host="localhost",
        port=port,
        ca_pem=ca,
        certificate_pem=certificate,
        key_pem=key,
    )
    with Client(settings) as client:
        print("connected with certificates from memory:", client.version == Version.V2_1)
    # [/in-memory]


def pkcs12_archive(made: Path) -> bytes | None:
    """The client's certificate and key as a PKCS #12 archive whose password
    is `secret`, made with the openssl command, if there is one."""
    openssl = shutil.which("openssl")
    if openssl is None:
        return None
    archive = made / "client.p12"
    subprocess.run(
        [
            openssl,
            "pkcs12",
            "-export",
            "-in",
            str(directory / "client.pem"),
            "-inkey",
            str(directory / "client.key"),
            "-passout",
            "pass:secret",
            "-out",
            str(archive),
        ],
        check=True,
        stdin=subprocess.DEVNULL,
    )
    return archive.read_bytes()


@part
def _pkcs12() -> None:
    with tempfile.TemporaryDirectory() as made:
        archive = pkcs12_archive(Path(made))
        if archive is None:
            return
        port = options.port
        ca = directory / "ca.pem"
        # [pkcs12]
        settings = Options(
            host="localhost",
            port=port,
            ca_file=ca,
            pkcs12=archive,  # the bytes of the .p12 or .pfx file
            pkcs12_password="secret",
        )
        with Client(settings) as client:
            print("connected with a PKCS #12 archive:", client.version == Version.V2_1)
        # [/pkcs12]
        try:
            Client(dataclasses.replace(settings, pkcs12_password="wrong"))
        except KmipError as error:
            print("[pkcs12-password]")
            failed(error)


@part
def _https_json() -> None:
    # [https-json]
    settings = dataclasses.replace(options, port=https_port, https=True, encoding=Encoding.JSON)
    with Client(settings) as client:
        print(f"HTTPS and JSON, KMIP {client.version}")
    # [/https-json]


@part
def _server_name() -> None:
    # [server-name]
    # Connected by address, the certificate is checked against the name.
    by_address = dataclasses.replace(options, host="127.0.0.1", server_name="localhost")
    with Client(by_address) as client:
        print("the certificate of localhost, at 127.0.0.1:", client.version == Version.V2_1)
    # [/server-name]


@part
def _two_servers() -> None:
    port = https_port
    # [two-servers]
    # Two servers, each with what it needs; the code that uses them is the same.
    servers = {
        "a server that follows KMIP": options,
        "Cosmian KMS 5.30.0": dataclasses.replace(
            options,
            port=port,  # the one where it speaks HTTPS
            https=True,
            encoding=Encoding.JSON,
            profile=Profile.find("Cosmian KMS", "5.30.0"),
        ),
    }
    for name, settings in servers.items():
        with Client(settings) as client:
            created = client.create_aes_key(256, KeyPurpose.ENCRYPT)
            client.destroy(created.unique_identifier)
            print(f"{name}: a key made and destroyed")
    # [/two-servers]


@part
def _call_settings() -> None:
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    settings = dataclasses.replace(options, port=https_port, https=True, encoding=Encoding.JSON)
    with Client(settings) as client:
        # [call-settings]
        # This request writes its masks as numbers; the connection's others stay.
        created = client.create_aes_key(
            256, KeyPurpose.ENCRYPT, usage=usage, call=Call(mask_names=MaskNames.NUMBER)
        )
        # [/call-settings]
        client.destroy(created.unique_identifier)
        print("a key made with its mask as a number")


@part
def _set_settings() -> None:
    with Client(options) as client:
        # [set-settings]
        # From now on, masks as numbers; what Settings leaves at 0 stays as it was.
        client.set_settings(Settings(mask_names=MaskNames.NUMBER))
        print(client.settings().mask_names == MaskNames.NUMBER)
        # [/set-settings]


@part
def _profile_entries() -> None:
    # [profile-entries]
    for profile in Profile.all():
        for entry in profile.entries():
            print(f"{profile} sets {entry.setting}: {entry.note.reason[:40]}...")
    # [/profile-entries]


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


@part
def _server_error() -> None:
    with Client(options) as client:
        # [server-error]
        try:
            client.get("no-such-key")
        except ServerError as refused:
            print(refused)  # the message, and the hint on its own line
            print(refused.kind.name, refused.result_reason == ResultReason.ITEM_NOT_FOUND)
            print(refused.result_message)  # the server's own words
            print("sent:", not refused.nothing_was_sent)
        # [/server-error]


@part
def _origin() -> None:
    with Client(options) as client:
        # [origin]
        try:
            found = client.get("no-such-key")
            print("found", found.unique_identifier)  # the server said yes
        except KmipServerError as refused:
            # The server answered, and refused: its reason says why.
            print("refused:", refused.message)
        except KmipLibraryError as error:
            # No KMIP answer to act on: the kind says what failed.
            print("failed:", error.kind.name, error.message)
        # [/origin]


@part
def _traceback() -> None:
    try:
        with Client(options) as client:
            client.get(unique_identifier="no-such-key")
    except KmipError as error:
        # The last lines of the traceback of an error nobody caught.
        print("".join(traceback.format_exception_only(type(error), error)), end="")


@part
def _values() -> None:
    # [values]
    client = Client.over(Recorder(), Version.V2_1)
    mistakes: list[Callable[[], object]] = [
        lambda: Client(Options(host="kms.example.com", port=70000)),
        lambda: Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 2**40),
        lambda: Item.boolean(Tag.SENSITIVE, "no"),  # type: ignore[arg-type]
        lambda: Item.bytes(Tag.KEY_MATERIAL, 32),  # type: ignore[arg-type]
        lambda: Attributes().add_text(Tag.OBJECT_GROUP, "a\0b"),
        lambda: client.get(unique_identifier=7),  # type: ignore[arg-type]
    ]
    for mistake in mistakes:
        try:
            mistake()
        except (TypeError, ValueError) as error:
            print(f"{type(error).__name__}: {error}")
    client.close()
    # [/values]


@part
def _closed() -> None:
    # [closed]
    client = Client(options)
    client.close()
    client.close()  # closing again does nothing
    try:
        client.discover_versions()
    except ClosedError as closed:
        print(f"ClosedError: {closed}")
    # [/closed]


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------


@part
def _repr() -> None:
    # [repr]
    settings = Options(
        host="kms.example.com",
        username="backup-job",
        password="correct horse",
        pkcs12=b"...the archive...",
        pkcs12_password="battery staple",
    )
    print(settings)
    # [/repr]
    with Client(options) as client:
        identifier = client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier
        print("[repr-response]")
        # [repr-response]
        got = client.get(identifier, key_format_type=KeyFormatType.RAW)
        print(got)
        print(got.object.describe())
        # [/repr-response]
        client.destroy(identifier)


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------


@part
def _logging() -> None:
    # [logging]
    logging.basicConfig(stream=sys.stdout, format="%(levelname)s %(name)s %(message)s")
    log = logging.getLogger("kms")
    log.setLevel(logging.DEBUG)

    def trace(event: Event) -> None:
        # Messages and calls at DEBUG; reconnections, retries and failures
        # at WARNING. The text has no key material in it.
        if event.kind in (EventKind.REQUEST, EventKind.RESPONSE, EventKind.CALL):
            log.debug("%s", event.text)
        else:
            log.warning("%s", event.text)

    traced = dataclasses.replace(options, trace=trace)
    with Client(traced) as client, contextlib.suppress(ServerError):  # the trace tells it
        client.get("no-such-key")
    # [/logging]


@part
def _library_logs() -> None:
    # [library-logs]
    import kmipkit

    logging.basicConfig(stream=sys.stdout, format="%(levelname)s %(name)s %(message)s")
    kmipkit.enable_logging(logging.INFO)  # or logging.DEBUG, kmipkit.TRACE

    with Client(options) as client, contextlib.suppress(KmipServerError):
        client.get("no-such-key")

    kmipkit.disable_logging()
    # [/library-logs]


@part
def _detail() -> None:
    # [detail]
    try:
        Client(Options(host="localhost", port=1))
    except KmipLibraryError as error:
        print(error.message)
        print("detail:", error.detail)
    # [/detail]


@part
def _preview() -> None:
    with Client(options) as client:
        # [preview]
        request = operations.CreateRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .add_name("backups"),
        )
        client.validate_request(request)  # raises what send would, sends nothing
        print(client.preview_request(request))
        # [/preview]


# [hook-refuse]
def no_destroy(message: Item) -> Verdict:
    """Refuses every Destroy: this program never destroys keys."""
    for item in message.children(Tag.BATCH_ITEM):
        operation = item.child(Tag.OPERATION)
        if operation is not None and operation.get_enumeration() == Operation.DESTROY:
            return Refuse("this program never destroys keys")
    return Send()  # sent as it is
    # [/hook-refuse]


# [hook-fill]
def with_group(item: Item, group: str) -> Item:
    """A copy of `item` with an Object Group in every Attributes that has none."""
    if item.type != ItemType.STRUCTURE:
        return item
    copy = Item.structure(item.tag, *(with_group(child, group) for child in item))
    if item.tag == Tag.ATTRIBUTES and item.child(Tag.OBJECT_GROUP) is None:
        copy.add(Item.text(Tag.OBJECT_GROUP, group))
    return copy


def grouped(message: Item) -> Verdict:
    """Puts the key of every Create in the group "by-policy", if the program named none."""
    filled = Item.structure(message.tag)
    for item in message:
        operation = item.child(Tag.OPERATION)
        creates = operation is not None and operation.get_enumeration() == Operation.CREATE
        filled.add(with_group(item, "by-policy") if creates else item)
    return Fill(filled)
    # [/hook-fill]


@part
def _hook_refused() -> None:
    # [hook-set]
    policed = dataclasses.replace(options, request_hook=grouped)
    # [/hook-set]
    request = operations.CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY, attributes=aes_attributes()
    )
    with Client(policed) as client:
        assert "by-policy" in client.preview_request(request)
        key = client.send(request).unique_identifier
        # [hook-change]
        # From now on, every Destroy of this client is refused before it leaves.
        client.set_request_hook(no_destroy)
        try:
            client.destroy(key)
        except Refused as error:
            # Nothing was sent: the hook's reason is in the message.
            print(error)
        # [/hook-change]
        client.set_request_hook(None)
        client.destroy(key)


@part
def _shortcuts() -> None:
    with Client(options) as client:
        # [shortcuts]
        # Rust: client.create_aes_key(256, KeyPurpose.ENCRYPT).name("backups").send()
        created = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups")
        key = created.unique_identifier
        # Rust: client.get(&key).key_format(KeyFormatType::Raw).send()
        got = client.get(key, key_format_type=KeyFormatType.RAW)
        print(f"{key}: {len(got.object.key_bytes(client.version))} bytes")

        # The request a shortcut builds, without sending it (Rust:
        # .into_request()), checked and shown (Rust: .validate(), .preview()).
        request = operations.create_aes_key_request(256, KeyPurpose.ENCRYPT, name="backups")
        client.validate_request(request)
        print(client.preview_request(request))
        client.destroy(key)
        # [/shortcuts]


@part
def _unread_answer() -> None:
    if not unreadable_port:
        return
    # A server whose answers, in JSON, are not KMIP.
    settings = dataclasses.replace(
        options, port=unreadable_port, encoding=Encoding.JSON, version=Version.V2_1
    )
    with Client(settings) as client:
        # [unread-answer]
        # While diagnosing: keep up to 64 bytes of an answer that cannot be read.
        try:
            client.discover_versions(call=Call(keep_unread_answer=64))
        except InvalidResponse as error:
            print(error.message)
            answer = error.unread_answer
            if answer is not None:  # it can hold secrets: not for a log
                print(answer)  # only the encoding and the sizes
                print(answer.text)
        # [/unread-answer]


@part
def _not_in_version() -> None:
    with Client(options) as client:
        # [not-in-version]
        by_name = operations.GetRequest(unique_identifier=Id.name("backups"))
        try:
            client.validate_request(by_name)
        except KmipError as refused:
            print(refused)
            print("nothing was sent:", refused.nothing_was_sent, refused.is_not_in_version)
        # [/not-in-version]


# ---------------------------------------------------------------------------
# Threads and asyncio
# ---------------------------------------------------------------------------


@part
def _pool() -> None:
    # [pool]
    with Pool(dataclasses.replace(options, pool_wait=5), 2) as pool:

        def work() -> None:
            with pool.acquire() as client:  # waits for a free connection
                key = client.create_aes_key(256, KeyPurpose.ENCRYPT)
                client.destroy(key.unique_identifier)
            # the connection went back to the pool with the end of `with`

        threads = [threading.Thread(target=work) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        # How many it opened depends on timing; never more than its size.
        print(f"{len(threads)} threads, {pool.size} connections at most:", pool.idle <= pool.size)
    # [/pool]


@part
def _asyncio() -> None:
    # [asyncio]
    async def create_and_destroy(pool: AsyncPool) -> None:
        created = await pool.create_aes_key(
            256, KeyPurpose.ENCRYPT
        )  # the methods of Client, as coroutines
        await pool.destroy(created.unique_identifier)

    async def main() -> None:
        async with await AsyncPool.connect(options, 4) as pool:
            await asyncio.gather(*(create_and_destroy(pool) for _ in range(20)))
            print(f"20 keys made and destroyed over at most {pool.size} connections")

    asyncio.run(main())
    # [/asyncio]


# ---------------------------------------------------------------------------
# Answering the server
# ---------------------------------------------------------------------------


@part
def _handler() -> None:
    # [handler]
    class LoopBack:
        """A transport that hands each message to `respond`."""

        def __init__(self, handler: Handler) -> None:
            self.handler = handler

        def exchange(self, request: bytes) -> bytes:
            response, _role = respond(self.handler, request)
            return response

    class Keys(Handler):
        def __init__(self) -> None:
            self.received: dict[str, Item] = {}

        def on_put(self, request: PutRequest) -> None:
            if request.put_function == PutFunction.REPLACE:
                raise Refusal(ResultReason.PERMISSION_DENIED, "keys are not replaced here")
            if request.object is not None:
                # A copy that belongs to Python: it can be kept.
                self.received[str(request.unique_identifier)] = request.object

    # The server's side of it, in this process: a client whose messages
    # `respond` answers with the handler.
    handler = Keys()
    block = KeyBlock(KeyFormatType.RAW, os.urandom(32), CryptographicAlgorithm.AES, 256)
    key = SymmetricKey(block).to_item()
    with Client.over(LoopBack(handler), Version.V2_1) as server:
        server.put(unique_identifier="key-1", put_function=PutFunction.NEW, object=key)
        try:
            server.put(
                unique_identifier="key-2",
                put_function=PutFunction.REPLACE,
                replaced_unique_identifier="key-1",
                object=key,
            )
        except ServerError as refused:
            print(value_name(Tag.RESULT_REASON, refused.result_reason), refused.result_message)
    print(list(handler.received))
    # [/handler]


# ---------------------------------------------------------------------------
# Troubleshooting: the first failures, as they are printed
# ---------------------------------------------------------------------------


@part
def _untrusted() -> None:
    try:
        Client(dataclasses.replace(options, ca_file=None))
    except KmipError as error:
        failed(error)


@part
def _name_mismatch() -> None:
    try:
        Client(dataclasses.replace(options, host="127.0.0.1"))
    except KmipError as error:
        failed(error)


@part
def _no_client_certificate() -> None:
    try:
        Client(dataclasses.replace(options, certificate_file=None, key_file=None))
    except KmipError as error:
        failed(error)


@part
def _key_mismatch() -> None:
    try:
        Client(dataclasses.replace(options, key_file=directory / "server.key"))
    except KmipError as error:
        failed(error)


@part
def _der() -> None:
    with tempfile.TemporaryDirectory() as made:
        der = Path(made) / "ca.der"
        openssl = shutil.which("openssl")
        if openssl is None:
            return
        subprocess.run(
            [
                openssl,
                "x509",
                "-in",
                str(directory / "ca.pem"),
                "-outform",
                "DER",
                "-out",
                str(der),
            ],
            check=True,
        )
        try:
            Client(dataclasses.replace(options, ca_file=der))
        except KmipError as error:
            failed(error)


@part
def _missing_file() -> None:
    try:
        Client(dataclasses.replace(options, ca_file="/etc/kms/ca.pem"))
    except KmipError as error:
        failed(error)


@part
def _refused() -> None:
    try:
        Client(dataclasses.replace(options, port=1))
    except KmipError as error:
        failed(error)


@part
def _tls_to_https() -> None:
    try:
        Client(dataclasses.replace(options, port=https_port, timeout=0.5))
    except KmipError as error:
        failed(error)


@part
def _https_to_tls() -> None:
    try:
        Client(dataclasses.replace(options, https=True, timeout=2))
    except KmipError as error:
        failed(error)


@part
def _not_supported() -> None:
    with Client(options) as client:
        try:
            client.sign("fake-0", b"the data")
        except KmipError as error:
            failed(error)


@part
def _item_not_found() -> None:
    with Client(options) as client:
        try:
            client.get("nothing")
        except KmipError as error:
            failed(error)


@part
def _operation_not_in_version() -> None:
    with Client(options) as client:
        try:
            client.deactivate(unique_identifier="fake-0")
        except KmipError as error:
            failed(error)
            print("kind:", error.kind.name, "is_not_in_version:", error.is_not_in_version)


class Kmip1Server:
    """A transport that answers *Discover Versions* as a KMIP 1.x server
    does: with versions 1.4 to 1.0 only."""

    def exchange(self, request: bytes) -> bytes:
        header = Item.decode(request, Encoding.TTLV).child(Tag.REQUEST_HEADER)
        version = header.child(Tag.PROTOCOL_VERSION) if header is not None else None
        offered = [Item.protocol_version(Version(v)) for v in (0x104, 0x103, 0x102, 0x101, 0x100)]
        return Item.structure(
            Tag.RESPONSE_MESSAGE,
            Item.structure(
                Tag.RESPONSE_HEADER,
                version if version is not None else Item.protocol_version(Version.V2_1),
                Item.date_time(Tag.TIME_STAMP, 0),
                Item.integer(Tag.BATCH_COUNT, 1),
            ),
            Item.structure(
                Tag.BATCH_ITEM,
                Item.enumeration(Tag.OPERATION, Operation.DISCOVER_VERSIONS),
                Item.enumeration(Tag.RESULT_STATUS, ResultStatus.SUCCESS),
                Item.structure(Tag.RESPONSE_PAYLOAD, *offered),
            ),
        ).encode(Encoding.TTLV)


@part
def _no_common_version() -> None:
    try:
        Client.over(Kmip1Server())
    except KmipError as error:
        failed(error)


@part
def _unknown_profile() -> None:
    try:
        Profile.find("Cosmian KMS", "5.31.0")
    except KmipError as error:
        failed(error)


@part
def _pool_timeout() -> None:
    with Pool(dataclasses.replace(options, pool_wait=0.001), 1) as pool, pool.acquire():
        try:
            pool.acquire()
        except KmipError as error:
            failed(error)


@part
def _batch_placeholder() -> None:
    with Client(options) as client:
        # [batch]
        batch = client.batch()
        created = batch.create_aes_key(
            256, KeyPurpose.ENCRYPT, name="backups"
        )  # adds the request, gives a receipt
        destroyed = batch.destroy(Id.placeholder())  # the key just made
        results = batch.send()
        print(results.get(created).unique_identifier, results.get(destroyed).unique_identifier)
        print(len(results), "results;", len(results.raw_ttlv or b""), "bytes of TTLV")
        # [/batch]


@part
def _batch_loop() -> None:
    with Client(options) as client:
        # [batch-loop]
        batch = client.batch()
        for key in ["key-1", "key-2", "key-3"]:
            batch.destroy(key)
        # [/batch-loop]
        assert len(batch) == 3


def main() -> None:
    global options, directory, https_port, unreadable_port  # noqa: PLW0603 - the parts read them
    directory = Path(sys.argv[1])
    tls_port, https_port = int(sys.argv[2]), int(sys.argv[3])
    unreadable_port = int(os.environ.get("KMIP_UNREADABLE_PORT", "0"))
    options = Options(
        host="localhost",
        port=tls_port,
        ca_file=directory / "ca.pem",
        certificate_file=directory / "client.pem",
        key_file=directory / "client.key",
        timeout=10,
    )
    only = set(sys.argv[4:])
    for name, run in PARTS:
        if only and name not in only:
            continue
        print(f"[{name}]")
        run()
        sys.stdout.flush()


if __name__ == "__main__":
    main()
