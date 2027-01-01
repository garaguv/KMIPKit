"""KMIPKit for Python: a client of the Key Management Interoperability
Protocol (KMIP 2.0, 2.1 and 3.0): every operation, over TLS or HTTPS, in
TTLV, JSON or XML.

    from kmipkit import Attributes, Client, Options
    from kmipkit.constants import CryptographicAlgorithm, ObjectType, Tag

    options = Options(host="kms.example.com", ca_file="ca.pem",
                      certificate_file="client.pem", key_file="client.key")
    with Client(options) as client:
        attributes = (
            Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        )
        created = client.create(object_type=ObjectType.SYMMETRIC_KEY,
                                attributes=attributes)
        print(created.unique_identifier)

What is where:

    Client, Options      One connection, and how to make it. A method per
                         operation (client.create, client.get...), with the
                         fields of the request as keyword arguments; the
                         Rust client's shortcuts take the arguments of its
                         call first:
                         client.create_aes_key(256, KeyPurpose.ENCRYPT),
                         client.encrypt(key, data).
    Profile, Call        A server's profile, for its connection (built in,
                         or loaded from a file; client.detect_profile()
                         says which one a server needs); the settings of
                         one call, before the connection's.
    Settings             The settings as one value: for Options, a Call,
                         a Batch, or a client already connected.
    Pool, AsyncPool      Connections shared by threads; the same for asyncio.
    Batch, AsyncBatch    Several requests in one message, of a client or of a pool.
    Attributes, Item     The attributes of an object; any structure of KMIP.
    CryptographicParameters, RevocationReason, Name, KeyBlock, SymmetricKey...
                         The structures built most, from named fields:
                         .to_item() gives the Item a request takes.
    KmipError            Every failure: a KmipServerError (the server
                         answered, and refused) or a KmipLibraryError (no KMIP
                         answer to act on), by kind under them (ServerError,
                         TlsError, TimeoutFailure...), with a hint.
    enable_logging       The library's logs, off by default, to the logger
                         `kmipkit` of `logging`.
    UnreadAnswer         An answer that could not be read, kept in its
                         error for diagnosis when asked (keep_unread_answer).
    Handler, Listener    Answering what a server sends (Put, Notify, Query).
    kmipkit.probe        Measure what a server needs beyond the standard and
                         write its profile: probe.run(ProbeOptions(...)), and
                         the command kmipkit-probe. It leaves nothing on the
                         server that can be used.
    kmipkit.constants    Every tag, enumeration and mask of the specification.
    kmipkit.operations   The request and response class of every operation.
    kmipkit.vendors      What each product the library knows adds to KMIP.

The work is done by the native library of KMIPKit (`kmipkit_c`), loaded
through `ctypes` the first time the package is used: from the path given
to `load_library`, the environment variable KMIPKIT_LIBRARY, a copy inside
the package, or the system's loader, in that order. The guide is
docs/python.md in the repository.
"""

from __future__ import annotations

# `kmipkit.vendors` is there as soon as `kmipkit` is imported, as a hint
# names it (`kmipkit.vendors.Cosmian.CertificateAttributes`).
from . import vendors as vendors

# `kmipkit.probe` too, as its functions are named: `kmipkit.probe.run`.
from . import probe as probe  # isort: skip

# And `kmipkit.byok`: `kmipkit.byok.wrap`.
from . import byok as byok  # isort: skip

# And `kmipkit.parameters`: `kmipkit.parameters.aes_gcm`.
from . import parameters as parameters  # isort: skip

# And `kmipkit.tape`: `kmipkit.tape.key_identifier`.
from . import tape as tape  # isort: skip

# And `kmipkit.transfer`: `kmipkit.transfer.run`.
from . import transfer as transfer  # isort: skip
from ._core import Call, DataSource, HeaderFields, Id, Receipt, Request, Response, Settings
from ._library import load_library
from ._logs import TRACE, disable_logging, enable_logging, logging_level
from .aio import AnswerKept, AsyncClient, AsyncPool, AsyncTransport
from .attributes import Attributes
from .batch import AsyncBatch, Batch, BatchResults
from .blind_index import BlindIndex
from .client import (
    Client,
    DetectedProfile,
    Event,
    Fill,
    Options,
    Pool,
    Profile,
    ProfileEntry,
    ProfileIdentity,
    ProfileNote,
    Refuse,
    RequestHook,
    Retry,
    Send,
    TlsDetails,
    Trace,
    Transport,
    Vendor,
    Verdict,
)
from .constants import Origin
from .daily import EncryptedData, Found, PostQuantumReadiness, Protection
from .envelope import Envelope, RewrapReport, SealedInfo
from .errors import (
    ClosedError,
    ConfigurationError,
    ConnectionFailure,
    Done,
    ErrorValues,
    HttpError,
    Integrity,
    InternalError,
    InvalidArgument,
    InvalidRequest,
    InvalidResponse,
    KmipError,
    KmipLibraryError,
    KmipServerError,
    Left,
    ListenerClosed,
    LoadProblem,
    NoCommonVersion,
    NotPerformed,
    Pending,
    PlanChanged,
    PoolTimeout,
    Refused,
    Sent,
    ServerError,
    TimeoutFailure,
    TlsError,
    UnreadAnswer,
)
from .item import (
    FipsState,
    Item,
    Naming,
    VendorAttributeName,
    VendorEntry,
    abi_version,
    all_tags,
    fips_state,
    library_path,
    library_version,
    load_vendor,
    load_vendor_text,
    mask_describe,
    openssl_version,
    status_name,
    tag_from_name,
    tag_in_version,
    tag_name,
    tag_wire_name,
    validate_vendor,
    value_from_name,
    value_in_version,
    value_name,
    value_wire_name,
    values_of,
    vendor_product,
    vendor_products,
    vendor_tag,
    vendor_tags,
    vendor_value,
    vendor_values,
)
from .jws import JwsKey, jwk_set
from .probe import (
    ProbeFinding,
    ProbeInterrupted,
    ProbeLost,
    ProbeObject,
    ProbeObservation,
    ProbeOptions,
    ProbeResult,
    ProbeStop,
)
from .purge import Purged, PurgeLink, PurgePlan
from .rotate import KeyProblem, RotatedKey
from .serve import (
    Connection,
    Handler,
    Incoming,
    Listener,
    ListenerOptions,
    Refusal,
    message_length,
    respond,
)
from .structures import (
    Certificate,
    CryptographicDomainParameters,
    CryptographicParameters,
    KeyBlock,
    Name,
    PrivateKey,
    PublicKey,
    RevocationReason,
    SecretData,
    Structure,
    SymmetricKey,
)

#: The version of the package, released as `python-vX.Y.Z`: the `version` of
#: pyproject.toml (`cargo xtask check` holds them equal). The C library has
#: its own (`library_version()`); what must match is its ABI (`abi_version()`).
__version__ = "1.6.1"

__all__ = [
    "TRACE",
    "AnswerKept",
    "AsyncBatch",
    "AsyncClient",
    "AsyncPool",
    "AsyncTransport",
    "Attributes",
    "Batch",
    "BatchResults",
    "BlindIndex",
    "Call",
    "Certificate",
    "Client",
    "ClosedError",
    "ConfigurationError",
    "Connection",
    "ConnectionFailure",
    "CryptographicDomainParameters",
    "CryptographicParameters",
    "DataSource",
    "DetectedProfile",
    "Done",
    "EncryptedData",
    "Envelope",
    "ErrorValues",
    "Event",
    "Fill",
    "FipsState",
    "Found",
    "Handler",
    "HeaderFields",
    "HttpError",
    "Id",
    "Incoming",
    "Integrity",
    "InternalError",
    "InvalidArgument",
    "InvalidRequest",
    "InvalidResponse",
    "Item",
    "JwsKey",
    "KeyBlock",
    "KeyProblem",
    "KmipError",
    "KmipLibraryError",
    "KmipServerError",
    "Left",
    "Listener",
    "ListenerClosed",
    "ListenerOptions",
    "LoadProblem",
    "Name",
    "Naming",
    "NoCommonVersion",
    "NotPerformed",
    "Options",
    "Origin",
    "Pending",
    "PlanChanged",
    "Pool",
    "PoolTimeout",
    "PostQuantumReadiness",
    "PrivateKey",
    "ProbeFinding",
    "ProbeInterrupted",
    "ProbeLost",
    "ProbeObject",
    "ProbeObservation",
    "ProbeOptions",
    "ProbeResult",
    "ProbeStop",
    "Profile",
    "ProfileEntry",
    "ProfileIdentity",
    "ProfileNote",
    "Protection",
    "PublicKey",
    "PurgeLink",
    "PurgePlan",
    "Purged",
    "Receipt",
    "Refusal",
    "Refuse",
    "Refused",
    "Request",
    "RequestHook",
    "Response",
    "Retry",
    "RevocationReason",
    "RewrapReport",
    "RotatedKey",
    "SealedInfo",
    "SecretData",
    "Send",
    "Sent",
    "ServerError",
    "Settings",
    "Structure",
    "SymmetricKey",
    "TimeoutFailure",
    "TlsDetails",
    "TlsError",
    "Trace",
    "Transport",
    "UnreadAnswer",
    "Vendor",
    "VendorAttributeName",
    "VendorEntry",
    "Verdict",
    "abi_version",
    "all_tags",
    "disable_logging",
    "enable_logging",
    "fips_state",
    "jwk_set",
    "library_path",
    "library_version",
    "load_library",
    "load_vendor",
    "load_vendor_text",
    "logging_level",
    "mask_describe",
    "message_length",
    "openssl_version",
    "respond",
    "status_name",
    "tag_from_name",
    "tag_in_version",
    "tag_name",
    "tag_wire_name",
    "validate_vendor",
    "value_from_name",
    "value_in_version",
    "value_name",
    "value_wire_name",
    "values_of",
    "vendor_product",
    "vendor_products",
    "vendor_tag",
    "vendor_tags",
    "vendor_value",
    "vendor_values",
]
