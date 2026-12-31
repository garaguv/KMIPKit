"""The central server of policies, and the commands of whoever runs it."""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Sequence
from ctypes import addressof, byref, c_bool, c_char_p, c_size_t, c_void_p, sizeof
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any

from kmipkit._values import Time

from . import _ffi
from ._ffi import lib
from ._owned import Owned, c_bytes, expect, flag, made, owned_text, strings, whole, wipe
from ._owned import c_text as _c
from ._owned import ms as _ms
from .checks import CheckAnswer, answers_of, asked, wait_ms, written
from .errors import check
from .policy import SigningKey, TrustedKey, keys_array, signers

#: What `CentralServer` does unless told otherwise. How often it reads its folder.
DEFAULT_EVERY = timedelta(seconds=1)
#: How often it asks each client whether it is there.
DEFAULT_PING = timedelta(seconds=10)
#: Its TLS handshakes at once.
DEFAULT_HANDSHAKES = 64
#: Those from one address.
DEFAULT_HANDSHAKES_PER_ADDRESS = 8
#: How long a handshake may take.
DEFAULT_HANDSHAKE_TIMEOUT = timedelta(seconds=5)
#: Its connections open at once.
DEFAULT_MAX_CONNECTIONS = 2048
#: Those with one Common Name.
DEFAULT_MAX_CONNECTIONS_PER_CLIENT = 256
#: The largest answer to a check it reads, in bytes.
DEFAULT_MAX_MESSAGE_SIZE = 2 * 1024 * 1024
#: The file of the assignments, in the folder of the policies.
CLIENTS_FILE = "clients.yaml"
#: Its own folder, in the folder of the policies.
STATE_FOLDER = ".state"
#: The file of its status, in its own folder.
STATUS_FILE = "status.json"


class DeliveryAnswer(Enum):
    """What a program answered when it was sent a version of a policy."""

    #: It is in force there.
    APPLIED = "applied"
    #: It refused it: invalid, not signed, older than the version in force,
    #: or below its floor.
    REFUSED = "refused"
    #: It could not be sent, or the answer read: the connection ended.
    FAILED = "failed"
    #: The policy is no longer given to it, and it keeps it: signatures, or
    #: another policy needs it.
    KEPT = "kept"
    #: An answer of a newer library that this package does not know.
    OTHER = "other"

    @classmethod
    def _missing_(cls, value: object) -> DeliveryAnswer:
        del value
        return cls.OTHER


class StandingState(Enum):
    """Where a program stands with a policy."""

    #: The version published is in force there.
    APPLIED = "applied"
    #: The version published says `deprecated: true`, and the policy is no
    #: longer applied there.
    DEPRECATED = "deprecated"
    #: It refused the version published.
    REFUSED = "refused"
    #: It is no longer given it, and keeps it: signatures, or another policy
    #: needs it.
    KEPT = "kept"
    #: It has not answered for the version published yet.
    PENDING = "pending"
    #: A state of a newer library that this package does not know.
    OTHER = "other"

    @classmethod
    def _missing_(cls, value: object) -> StandingState:
        del value
        return cls.OTHER


@dataclass(frozen=True)
class PolicyStanding:
    """Where a program stands with the policy `policy`, and `why`, None unless
    it is `REFUSED` or `KEPT`. The program may have written `why`: escape it before
    a terminal or a log sees it."""

    policy: str
    state: StandingState
    why: str | None


@dataclass(frozen=True)
class PolicyStatus:
    """A policy published: its `name`, the *Unique Identifier* of the version
    published (`version`), its `serial`, whether it says `deprecated: true`, and
    `since` when it is published."""

    name: str
    version: str
    serial: int
    deprecated: bool
    since: datetime


@dataclass(frozen=True)
class ClientStatus:
    """A program, as one of its connections shows it: the `number` of the
    connection, the subject of its certificate (`identity`) and its Common Name
    (`cn`, or None), the `line` of `clients.yaml` that decides for it (None if none
    matches: it is refused), whether it is `connected`, `since` when it is connected
    or gone, and where it stands with each of its `policies`."""

    number: int
    identity: str
    cn: str | None
    line: int | None
    connected: bool
    since: datetime
    policies: list[PolicyStanding]


@dataclass(frozen=True)
class CentralStatus:
    """What a central server knows, read from the JSON of
    `CentralServer.status` or of its `status.json` (`of`): each of its `policies`,
    each program that listens or listened, or is refused (`clients`), what is
    wrong now (`problems`), and `has_trouble`, whether something needs a person: a
    problem, a program that no line of `clients.yaml` names, a policy that a
    program refused or, from 1.6.0 on, a status written over 60 seconds ago.
    `written` is when: the server writes its file every 10 seconds (None in the file
    of a server older than 1.6.0). From 1.5.0 on."""

    policies: list[PolicyStatus]
    clients: list[ClientStatus]
    problems: list[str]
    has_trouble: bool
    written: datetime | None = None

    @staticmethod
    def of(text: str) -> CentralStatus:
        """The status that `text` says: what `CentralServer.status` gave, or what
        is in a `status.json`. `AgilityError` if it is not a status."""
        given, trouble = _c(text), c_bool()
        check(lambda error: lib().kmip_agility_status_has_trouble(given, byref(trouble), error))
        status = json.loads(text)
        return CentralStatus(
            [
                PolicyStatus(
                    policy["name"],
                    policy["version"],
                    policy["serial"],
                    policy["state"] == "deprecated",
                    _since(policy),
                )
                for policy in status["policies"]
            ],
            [
                ClientStatus(
                    client["number"],
                    client["identity"],
                    client["cn"],
                    client["line"],
                    client["connected"],
                    _since(client),
                    [
                        PolicyStanding(one["policy"], StandingState(one["state"]), one.get("why"))
                        for one in client["policies"]
                    ],
                )
                for client in status["clients"]
            ],
            status["problems"],
            trouble.value,
            _since(status, "written") if status.get("written") is not None else None,
        )


def _since(value: dict[str, Any], key: str = "since") -> datetime:
    return datetime.fromtimestamp(value[key], UTC)


@dataclass(frozen=True)
class Delivery:
    """The last version of the policy `policy` that a central server sent to
    a program: its *Unique Identifier* (`object`, the `version` of that
    policy in `CentralStatus`), the `answer`, and `why`, None if it
    is `APPLIED`. The program may have written `why`: escape it before a terminal
    or a log sees it."""

    policy: str
    object: str
    answer: DeliveryAnswer
    why: str | None


@dataclass(frozen=True)
class PublishedPolicy:
    """A policy that a central server gives: its `name`, and the
    `unique_identifier` of the version it gives, the `object` of a `Delivery`.
    From 1.4.0 on."""

    name: str
    unique_identifier: str


@dataclass(frozen=True)
class ClientReport:
    """What a central server knows of a connection: its `number`, from 1, in
    the order they were accepted; `identity`, the subject of the client's
    certificate; the `address` it connected from, `host:port` (None if it is
    not known); whether it is open (`connected`) and new versions are pushed
    on it (`listening`); the `policies` clients.yaml gives it (None if no
    line matches it: it is refused); and the last version of each policy
    sent, `deliveries`. `json` is the library's JSON of it, as it was read
    (from 1.6.0 on)."""

    number: int
    identity: str
    address: str | None
    connected: bool
    listening: bool
    policies: list[str] | None
    deliveries: list[Delivery]
    #: Not compared nor shown: it says the same as the others again.
    json: str | None = field(default=None, compare=False, repr=False)


class CentralServer(Owned):
    """A central server of policies (docs/agility/central-server.md): it
    reads a folder, and gives each client, known by the CN of its
    certificate, the policies `clients.yaml` assigns it, over KMIP with
    mutual TLS, pushing each new version. It runs until `close()`."""

    def __init__(
        self,
        folder: str | os.PathLike[str],
        certificate_file: str | os.PathLike[str] | None = None,
        key_file: str | os.PathLike[str] | None = None,
        ca_file: str | os.PathLike[str] | None = None,
        *,
        address: str | None = None,
        every: Time | None = None,
        ping_every: Time | None = None,
        signed_by: Sequence[TrustedKey] | None = None,
        clients: str | os.PathLike[str] | None = None,
        state: str | os.PathLike[str] | None = None,
        handshakes: tuple[int, int] | None = None,
        handshake_timeout: Time | None = None,
        max_connections: int = 0,
        minimum_tls_version: int = 0,
        cipher_list: str | None = None,
        cipher_suites: str | None = None,
        message_timeout: Time | None = None,
        certificate_pem: bytes | bytearray | memoryview | None = None,
        key_pem: bytes | bytearray | memoryview | None = None,
        pkcs12: bytes | bytearray | memoryview | None = None,
        pkcs12_password: str | None = None,
        key_passphrase: str | None = None,
        ca_pem: bytes | bytearray | memoryview | None = None,
        timeout: Time | None = None,
        accept_timeout: Time | None = None,
        max_message_size: int = 0,
        max_depth: int = 0,
        max_connections_per_client: int = 0,
        crl_file: str | os.PathLike[str] | None = None,
        crl_pem: bytes | bytearray | memoryview | None = None,
        server_names: Sequence[str] = (),
        max_message_items: int = 0,
        ca_files: Sequence[str | os.PathLike[str]] = (),
        crl_files: Sequence[str | os.PathLike[str]] = (),
        allow_common_name: bool = False,
    ) -> None:
        """Starts a server of the policies of `folder`, with its certificate
        and key, accepting the clients `ca_file` signs. `address`: where it
        listens (None: `0.0.0.0:5696`; port 0: any free port); `every`: how
        often it reads the folder (None: every second); `ping_every`: how
        often it asks each client something (None: every 10 seconds); `signed_by`: the keys every
        policy must be signed by (None: no signature is asked for; an empty list
        is a `ValueError`); `clients`: the assignments (None:
        `clients.yaml` in the folder); `state`: the folder where it keeps the
        serials it published (None: `.state` in the folder); `handshakes`:
        TLS handshakes at once, in all and from one address (None: 64 and
        8); `handshake_timeout` (None: 5 seconds); `max_connections`, open
        at once (0: 2048); `max_connections_per_client`, those with one Common
        Name, past which a new one is closed (0: 256; from 1.6.0 on; the copies
        of a program that share a certificate are one client);
        `minimum_tls_version`: the oldest TLS accepted
        from whoever connects, `kmipkit.constants.TlsVersion.TLS_1_2` or `TLS_1_3`:
        one that offers only older versions fails the handshake (0: TLS
        1.2); `cipher_list`: the TLS 1.2 ciphers accepted, in OpenSSL's
        syntax: whoever connects and shares none fails the handshake, and a
        list OpenSSL does not accept is an `AgilityError` with
        `CONFIGURATION` (None: those of Mozilla's "intermediate"
        configuration for servers, ECDHE and DHE with AES-GCM or
        ChaCha20-Poly1305); `cipher_suites`: the TLS 1.3 ones, another
        setting (None:
        `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`);
        `message_timeout`: how long a whole message may take on a
        connection, from its first byte to its last, however its bytes are
        spread (None: 120 seconds, or `timeout` if that is longer or for
        ever; negative: no bound beyond `timeout`, from 1.4.0 on): past it the
        connection is closed, so
        that whoever sends a byte now and then cannot hold it. The last four
        are from 1.2.0 on.

        The certificate is required, in one of three ways: `certificate_file`
        and `key_file`; the same in memory, `certificate_pem` and `key_pem`;
        or `pkcs12`, an archive, with its `pkcs12_password`. So are the
        authorities of the clients: `ca_file`, `ca_files`, `ca_pem` or several.
        `key_passphrase` is that of an encrypted key: without it, one is an
        error. All but the files are from 1.4.0 on.

        So are the rest of its listener's: `timeout`, how long to wait for
        each read and write, and so for a client's next request (None: 30
        seconds; negative: for ever); `accept_timeout`, how long each wait
        for a connection lasts before it waits again (None: 5 minutes;
        negative: for as long as it takes); `max_message_size`, in bytes (0:
        2 MiB; 16 MiB before 1.6.0); and `max_depth`, the deepest nesting accepted (0: 64; at most
        128).

        From 1.6.0 on, as those of a `kmipkit.Listener`: `crl_file`, `crl_pem`
        or both, the revocation lists (PEM) in which the certificate of each
        client, and those of its chain, are looked for: a revoked one is not let
        in. The file is read again for each connection, and while it cannot be
        used, or its *Next Update* has passed, nobody is let in.
        `server_names`: only clients whose certificate is for one of these names
        are let in (none: any that the authorities signed). `max_message_items`:
        the most items of a message of a client (0: 16,384). `ca_files` and
        `crl_files`: more files like `ca_file` and like `crl_file`, each read
        again as those are: what is in all of them counts.

        From 2.0.0 on, `allow_common_name`: whether the `server_names` are looked
        for in the *Common Name* too, of a certificate that has no host name in
        its *Subject Alternative Name*.

        A time or a number of zero is the default of each."""
        total, per_address = handshakes if handshakes is not None else (0, 0)
        size_t = 8 * sizeof(c_size_t)
        whole_message = _ms(message_timeout, for_ever=True)
        options = _ffi.CentralOptions(
            size=sizeof(_ffi.CentralOptions),
            folder=_c(folder),
            certificate_file=_c(certificate_file),
            key_file=_c(key_file),
            ca_file=_c(ca_file),
            address=_c(address),
            every_ms=_ms(every),
            ping_ms=_ms(ping_every),
            clients_file=_c(clients),
            state_folder=_c(state),
            handshakes=whole(total, "handshakes", size_t),
            handshakes_per_address=whole(per_address, "handshakes per address", size_t),
            handshake_timeout_ms=_ms(handshake_timeout),
            max_connections=whole(max_connections, "max_connections", size_t),
            cipher_list=_c(cipher_list),
            cipher_suites=_c(cipher_suites),
            minimum_tls_version=whole(minimum_tls_version, "minimum_tls_version", 32),
            message_timeout_ms=whole_message % 2**64,
            timeout_ms=_ms(timeout, for_ever=True),
            accept_timeout_ms=_ms(accept_timeout, for_ever=True),
            max_message_size=whole(max_message_size, "max_message_size", size_t),
            max_depth=whole(max_depth, "max_depth", size_t),
            max_connections_per_client=whole(
                max_connections_per_client, "max_connections_per_client", size_t
            ),
            crl_file=_c(crl_file),
            max_message_items=whole(max_message_items, "max_message_items", size_t),
            allow_common_name=flag(allow_common_name, "allow_common_name"),
        )
        for name, texts in (
            ("server_names", server_names),
            ("ca_files", ca_files),
            ("crl_files", crl_files),
        ):
            if isinstance(texts, (str, os.PathLike)):
                raise TypeError(f"{name} is a sequence, not one alone")
            each = [_c(text) for text in texts]
            setattr(options, name, (c_char_p * len(each))(*each))
            setattr(options, f"{name}_count", len(each))
        options.pkcs12_password = _c(pkcs12_password, "pkcs12_password")
        options.key_passphrase = _c(key_passphrase, "key_passphrase")
        copies = []
        try:
            for name, given in (
                ("certificate_pem", certificate_pem),
                ("key_pem", key_pem),
                ("pkcs12", pkcs12),
                ("ca_pem", ca_pem),
                ("crl_pem", crl_pem),
            ):
                if given is not None:
                    array, length = c_bytes(given)
                    copies.append(array)
                    setattr(options, name, _ffi.Bytes(addressof(array), length))
            with keys_array(signers(signed_by)) as (options.signed_by, options.signed_by_count):
                super().__init__(
                    made(lib().kmip_agility_central_start, byref(options)),
                    "kmip_agility_central_free",
                )
        finally:
            for array in copies:
                wipe(array)
        with self._use() as handle:
            self._address = str(lib().kmip_agility_central_address(handle).decode("utf-8"))
            self._port = int(lib().kmip_agility_central_port(handle))

    @property
    def address(self) -> str:
        """The address it listens on, as `host:port`; once it is closed, the
        one it had."""
        return self._address

    @property
    def port(self) -> int:
        """The port it listens on; once it is closed, the one it had."""
        return self._port

    def refresh(self) -> list[str]:
        """Reads the folder now, as it does every `every`, and pushes what
        changed: the names of the policies it pushed."""
        with self._use() as handle:
            return strings(c_void_p(made(lib().kmip_agility_central_refresh, handle)))

    def status(self) -> str:
        """What it publishes and who is connected: the JSON of its `status.json`,
        which `CentralStatus.of` reads."""
        out = c_void_p()
        with self._use() as handle:
            check(lambda error: lib().kmip_agility_central_status(handle, byref(out), error))
        return owned_text(out)

    def policies(self) -> list[PublishedPolicy]:
        """The policies it gives, by name, the deprecated ones too. From 1.4.0
        on."""
        names, versions = c_void_p(), c_void_p()
        with self._use() as handle:
            check(
                lambda error: lib().kmip_agility_central_policies(
                    handle, byref(names), byref(versions), error
                )
            )
        given = strings(names), strings(versions)
        return [PublishedPolicy(*one) for one in zip(*given, strict=True)]

    def clients(self) -> list[ClientReport]:
        """What it knows of each connection, those open and the last 256 that
        ended: from where each program connects, whether it listens, and the
        version of each policy it was sent. From 1.4.0 on."""
        with self._use() as handle:
            clients = asked(lib().kmip_agility_central_clients, handle)
        return [
            ClientReport(
                client["number"],
                client["identity"],
                client["address"],
                client["connected"],
                client["listening"],
                client["policies"],
                [
                    Delivery(
                        sent["policy"], sent["object"], DeliveryAnswer(sent["answer"]), sent["why"]
                    )
                    for sent in client["deliveries"]
                ],
                written(client),
            )
            for client in clients
        ]

    def check(self, policy: str, cn: str, wait: Time) -> list[CheckAnswer]:
        """Asks the programs that listen, and whose Common Name matches `cn`
        (where `*` stands for any text), whether the KMSs they registered
        with `Store.check_with` can make the keys of `policy`: the text of a
        policy, which need not be published nor signed, and which no program
        applies. It waits for the answers at most `wait`, an hour at most;
        zero does not wait. One answer for each program, in the order of the
        names. `AgilityError` with `INVALID_POLICY` if the policy is not
        valid."""
        given = _c(policy), _c(cn), wait_ms(wait)
        with self._use() as handle:
            return answers_of(asked(lib().kmip_agility_central_check, handle, *given))

    def close(self) -> None:
        """Stops it: it closes its connections and stops reading."""
        super().close()


def validate(
    folder: str | os.PathLike[str],
    clients: str | os.PathLike[str] | None = None,
    keys: Sequence[TrustedKey] | None = None,
    state: str | os.PathLike[str] | None = None,
) -> list[str]:
    """Checks a folder as a central server would publish it, without
    starting anything: each file (with `keys`, its signature; an empty list of
    them is a `ValueError`), that no two say the same name, the assignments
    (`clients`, or `clients.yaml` in the folder), and with the server's `state`
    folder, that no serial goes down.
    One line per mistake, as a compiler writes them; none if it can be
    published."""
    paths = _c(folder), _c(clients)
    where = _c(state)
    with keys_array(signers(keys)) as array:
        return strings(c_void_p(made(lib().kmip_agility_validate, *paths, *array, where)))


def _mark(
    function: str, folder: str | os.PathLike[str], name: str, signing: SigningKey | None
) -> Path:
    out = c_void_p()
    if signing is not None:
        expect(SigningKey, signing, "signing")
    given = _c(folder), _c(name)
    with contextlib.nullcontext() if signing is None else signing._use() as key:
        check(lambda error: getattr(lib(), function)(*given, key, byref(out), error))
    return Path(owned_text(out))


def deprecate(folder: str | os.PathLike[str], name: str, signing: SigningKey | None = None) -> Path:
    """Deprecates the policy `name` of `folder`: a new version of its file,
    with `deprecated: true` and its serial raised by one; a signed one is
    signed again with `signing`. The file written. A policy is never
    deleted: deprecated, it is no longer applied."""
    return _mark("kmip_agility_deprecate", folder, name, signing)


def restore(folder: str | os.PathLike[str], name: str, signing: SigningKey | None = None) -> Path:
    """Restores the deprecated policy `name` of `folder`. The file written."""
    return _mark("kmip_agility_restore", folder, name, signing)


def check_with_server(
    state: str | os.PathLike[str], policy: str, cn: str, wait: Time
) -> list[CheckAnswer]:
    """Has the central server that runs with the state folder `state`, in
    this process or another, do what `CentralServer.check` does, as the
    command `kmipkit-agility-server check`: the question is left in that
    folder, where the caller must be able to write. `AgilityError` with
    `FAILED` if the policy is not valid or no server answers."""
    return answers_of(
        asked(lib().kmip_agility_check_with_server, _c(state), _c(policy), _c(cn), wait_ms(wait))
    )
