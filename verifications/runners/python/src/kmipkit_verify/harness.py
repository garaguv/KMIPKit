"""The machinery of the suite: connecting, running one check without letting
it stop the run, recording what happened, and cleaning up.

The counterpart of verifications/runners/c/harness.c and verifications/runners/rust/src/harness.rs.

HOW A CHECK IS WRITTEN

A check is a function `body(s: Session, argument) -> bool` given to
`Session.check()`. It returns True if the check passes. Every step that can
fail returns a false value (False, or None where it would give something)
after recording why in the session (the first failure is the one that
counts), so a body is a chain of

    created = s.go("Create", CreateRequest(...))
    if created is None:
        return False
"""

from __future__ import annotations

import os
import sys
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, NoReturn, TypeVar

from kmipkit import (
    Call,
    Client,
    Item,
    KmipError,
    Options,
    Request,
    Response,
    Vendor,
    tag_name,
    value_name,
)
from kmipkit.constants import (
    Connection,
    Encoding,
    EnumerationNames,
    ExtensionNames,
    MaskNames,
    QueryFunction,
    ResultReason,
    RevocationReasonCode,
    State,
    Status,
    Tag,
    UnreadableAttributes,
    Version,
)

from .catalogue import SUITES, Area, table_of
from .options import PROGRAM, asks, asks_in, option, profile, vendor_is

_R = TypeVar("_R", bound=Response)

# ---- KMIP versions --------------------------------------------------------

# The versions KMIPKit speaks, oldest first.
ALL_VERSIONS = (Version.V2_0, Version.V2_1, Version.V3_0)


def version_label(version: int) -> str:
    """ "2.0", "2.1", "3.0"."""
    labels = {int(Version.V2_0): "2.0", int(Version.V2_1): "2.1", int(Version.V3_0): "3.0"}
    return labels.get(int(version), "?")


def version_from_label(label: str) -> int:
    """The version with that label, or 0."""
    return next((int(v) for v in ALL_VERSIONS if version_label(v) == label), 0)


def fatal(message: str) -> NoReturn:
    """Ends the program: the run cannot say anything true about a server it
    did not reach as asked."""
    print(f"{PROGRAM}: {message}", file=sys.stderr)
    sys.exit(1)


# ---- Transports and configurations ----------------------------------------


class Transport(Enum):
    """How messages travel to the server."""

    TTLV_TLS = ("TTLV/TLS", "ttlv-tls")
    TTLV_HTTPS = ("TTLV/HTTPS", "ttlv-https")
    JSON_HTTPS = ("JSON/HTTPS", "json-https")
    XML_HTTPS = ("XML/HTTPS", "xml-https")

    @property
    def label(self) -> str:
        return self.value[0]

    @property
    def key(self) -> str:
        """The name of the transport in --transports."""
        return self.value[1]

    def port(self) -> int:
        """The port the transport uses in this run."""
        if self is Transport.TTLV_TLS:
            return _port_option("tls-port", 5696)
        return _port_option("https-port", 5696)

    def address(self) -> str:
        """The port and, over HTTPS, the path the transport uses in this run."""
        if self is Transport.TTLV_TLS:
            return f"port {self.port()}"
        return f"port {self.port()}, path `{_https_path()}`"


def _number_option(name: str, fallback: int, maximum: int, what: str) -> int:
    value = option(name)
    if value is None:
        return fallback
    if not value.isdigit() or int(value) > maximum:
        fatal(f"--{name} {value}: {what}")
    return int(value)


def _connection_option() -> Connection:
    """What --connection says: a connection kept open unless told otherwise."""
    value = option("connection")
    if value is None or value == "persistent":
        return Connection.PERSISTENT
    if value == "per-request":
        return Connection.PER_REQUEST
    fatal(f"--connection {value}: persistent or per-request")


def _port_option(name: str, fallback: int) -> int:
    return _number_option(name, fallback, 65535, "a port is a number")


def _https_path() -> str:
    return option("https-path") or "/kmip"


class Way(Enum):
    """How the library behaves in a check. Every check is tried the standard
    way first, and the flexible way only if that does not pass."""

    # The library as it is by default: what KMIP says and nothing else.
    STANDARD = 0
    # With the options it has to adapt to a server turned on: enumerations
    # in hexadecimal in JSON and XML, the attributes of a response that
    # cannot be read kept instead of failing, and the items of the product
    # --vendor names, by name. With --profile, the settings of that profile
    # instead.
    FLEXIBLE = 1


@dataclass(frozen=True)
class Config:
    """One way of talking to the server: every check runs once per
    configuration."""

    version: int
    transport: Transport

    @property
    def label(self) -> str:
        """ "2.1 TTLV/TLS"."""
        return f"{version_label(self.version)} {self.transport.label}"


@dataclass(frozen=True)
class Reach:
    """How a check about the connection itself reaches the server: the
    options of the run, changed. The default changes nothing."""

    minimum_tls: int = 0  # the oldest TLS accepted (`TlsVersion`); 0: as the run
    maximum_tls: int = 0  # the newest TLS offered (`TlsVersion`); 0: as the run
    # Another address of the server. Its certificate is still checked
    # against --server-name or --host.
    address: str | None = None
    # Another port; None: that of the transport.
    port: int | None = None
    # No credential in the requests, even if --username gives one.
    no_credential: bool = False
    # The TLS key exchange groups to offer, in OpenSSL's syntax; None: as the run.
    groups: str | None = None


def transport_options(
    transport: Transport, version: int, way: Way, reach: Reach | None = None
) -> Options:
    """How to connect as the options of the run say, changed as `reach` says,
    over `transport`, in `version` (0: the one the library negotiates), with
    the library behaving the `way` asked."""
    reach = reach or Reach()
    settings = Options(host=option("host") or "")
    settings.minimum_tls_version = reach.minimum_tls
    settings.maximum_tls_version = reach.maximum_tls
    settings.ca_file = option("ca")
    certificate, key = option("cert"), option("key")
    if certificate is not None and key is not None:
        settings.certificate_file = certificate
        settings.key_file = key
    archive = option("pkcs12")
    if archive is not None:
        try:
            settings.pkcs12 = Path(archive).read_bytes()
        except OSError:
            fatal(f"{archive} cannot be read")
        settings.pkcs12_password = option("pkcs12-password") or ""
    settings.server_name = option("server-name")
    if reach.address is not None:
        if settings.server_name is None:
            # The certificate is still checked against the name of --host.
            settings.server_name = settings.host
        settings.host = reach.address
    settings.cipher_list = option("cipher-list")
    settings.groups = reach.groups
    settings.insecure_skip_verification = option("insecure") is not None
    settings.allow_common_name = option("allow-common-name") is not None
    if option("timeout") is not None:
        settings.timeout = _number_option("timeout", 30, 86400, "a number of seconds")
    settings.connection = _connection_option()
    if version != 0:
        settings.version = version
    settings.port = reach.port or transport.port()
    if transport is not Transport.TTLV_TLS:
        settings.https = True
        settings.https_path = _https_path()
    if transport is Transport.JSON_HTTPS:
        settings.encoding = Encoding.JSON
    elif transport is Transport.XML_HTTPS:
        settings.encoding = Encoding.XML
    chosen = profile() if way is Way.FLEXIBLE else None
    if chosen is not None:
        settings.profile = chosen
        vendor = option("vendor")
        if vendor is not None:
            settings.vendors = [Vendor(vendor)]
    elif way is Way.FLEXIBLE:
        settings.enumeration_names = EnumerationNames.HEXADECIMAL
        settings.mask_names = MaskNames.NUMBER
        settings.unreadable_attributes = UnreadableAttributes.KEEP
        vendor = option("vendor")
        if vendor is not None:
            settings.vendors = [Vendor(vendor)]
            settings.extension_names = ExtensionNames.BY_NAME
    if option("username") is not None and not reach.no_credential:
        settings.username = option("username")
        settings.password = option("password")
    return settings


def transport_connect(
    transport: Transport, version: int, way: Way, reach: Reach | None = None
) -> Client:
    """Connects as `transport_options` says."""
    return Client(transport_options(transport, version, way, reach))


# ---- Outcomes and records -------------------------------------------------


class Kind(Enum):
    """What a check found, with the short name the report gives it."""

    # The server did it and the result is right.
    PASS = "pass"
    # The server refused or failed: Result Status other than Success.
    REFUSED = "server refuses"
    # The library could not write the request or read the response.
    LIBRARY = "library error"
    # Everything was exchanged, and the result is not what it must be.
    WRONG = "wrong result"
    # The library says the request does not exist in this KMIP version.
    NOT_IN_VERSION = "not in this version"
    # The message could not be exchanged.
    TRANSPORT = "transport error"
    # The check passes only the flexible way; `text` keeps the outcome of
    # the standard way.
    FLEXIBLE = "pass, flexible only"
    # Nothing was tried, and why: an option of the run, or something of the
    # server, that the check needs and is not there. It is no failure.
    NOT_RUN = "not run"


@dataclass(frozen=True)
class Outcome:
    kind: Kind
    # The outcome in one line, as the report shows it.
    text: str
    # The step that failed (REFUSED, LIBRARY, TRANSPORT); else None.
    step: str | None = None
    # The name of the Result Reason (REFUSED); else None.
    reason: str | None = None

    def is_pass(self) -> bool:
        """The check passes, the standard way or the flexible one."""
        return self.kind in (Kind.PASS, Kind.FLEXIBLE)

    def is_standard_pass(self) -> bool:
        """The check passes with the library as it is by default."""
        return self.kind is Kind.PASS

    def counts(self) -> bool:
        """Whether it says something of the server: neither what was not run nor
        what the version of KMIP does not have is in a total."""
        return self.kind not in (Kind.NOT_RUN, Kind.NOT_IN_VERSION)


_PASS = Outcome(Kind.PASS, "pass")


def _wrong(what: str) -> Outcome:
    return Outcome(Kind.WRONG, f"wrong result: {what}")


def _at(kind: Kind, step: str, what: str, error: str) -> Outcome:
    return Outcome(kind, f"{what} at {step}: {error}", step=step)


# The one reason that says whose it is (KMIP 2.1, 11.48.2).
_OF_A_CONSTRAINT = " (a constraint set in the server, and not a fault of it)"


def _refused(step: str, reason: int, said: str | None) -> Outcome:
    """The server refused `step`: `reason` is its Result Reason (0: none) and
    `said` its Result Message."""
    if reason == 0:
        name = "no Result Reason"
    else:
        name = value_name(Tag.RESULT_REASON, reason) or f"0x{reason:08X}"
    text = f"server refuses {step}: {name}: {said or ''}"
    if name == "Constraint Violation":
        text += _OF_A_CONSTRAINT
    return Outcome(Kind.REFUSED, text, step=step, reason=name)


_TRANSPORT_FAILURES = (
    Status.CONNECTION,
    Status.TIMEOUT,
    Status.TLS,
    Status.HTTP,
)


def is_transport_failure(status: int) -> bool:
    """Whether `status` is a failure of the transport: the message could not
    be exchanged."""
    return status in _TRANSPORT_FAILURES


def classify(step: str, error: KmipError) -> Outcome:
    """What a failed call means for the check that made it."""
    message = error.message or "no details"
    if error.kind == Status.SERVER:
        return _refused(step, error.result_reason, error.result_message)
    if error.kind == Status.INVALID_REQUEST and error.is_not_in_version:
        return Outcome(Kind.NOT_IN_VERSION, f"not in this version: {message}")
    if is_transport_failure(error.kind):
        return _at(Kind.TRANSPORT, step, "transport error", message)
    if error.kind == Status.CONFIGURATION:
        # What the library cannot do with what it has: a public key it cannot read.
        return _at(Kind.LIBRARY, step, "library error", message)
    if error.kind in (Status.INVALID_REQUEST, Status.INVALID_ARGUMENT):
        # Nothing was sent.
        what = f"the request cannot be encoded: {message}"
    else:
        # The detail says where in the answer, and what was found.
        where = f" ({error.detail})" if error.detail else ""
        what = f"the response cannot be read: {message}{where}"
    return _at(Kind.LIBRARY, step, "library error", what)


@dataclass
class Record:
    """One check, in one configuration."""

    area: Area
    row: str  # the row of the table: an operation, an algorithm...
    variant: str  # what is tried for that row
    sent: str  # the requests of the check, for the detail list
    config: Config
    outcome: Outcome
    notes: list[str] = field(default_factory=list)  # facts worth showing


# ---- The session ------------------------------------------------------------


def _destroy(client: Client, identifier: str) -> None:
    """Destroy; an archived object is not destroyed until it is recovered."""
    try:
        client.destroy(unique_identifier=identifier)
    except KmipError as error:
        if error.kind != Status.SERVER:
            raise
        try:
            client.recover(unique_identifier=identifier)
        except KmipError:
            raise error from None
        client.destroy(unique_identifier=identifier)


def _is_not_there(error: KmipError) -> bool:
    """Whether a server says with this error that it does not have the object."""
    return error.kind == Status.SERVER and error.result_reason in (
        ResultReason.ITEM_NOT_FOUND,
        ResultReason.OBJECT_NOT_FOUND,
        ResultReason.OBJECT_DESTROYED,
    )


def _exists(client: Client, identifier: str) -> bool:
    """Whether the server still has an object it did not destroy: it answers
    for it with a State other than the destroyed ones, or does not say that it
    has it no more."""
    try:
        answer = client.get_attributes(
            unique_identifier=identifier,
            attribute_references=[Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE)],
        )
    except KmipError as error:
        return not _is_not_there(error)
    return not any(
        item.tag == Tag.STATE
        and item.get_enumeration() in (State.DESTROYED, State.DESTROYED_COMPROMISED)
        for item in answer.attributes
    )


def destroy_all(client: Client, made: Sequence[str]) -> tuple[list[str], bool]:
    """Destroys what a check made in the server of `client`, the last one first
    and whatever state it is in. What it still has, and whether the connection
    was lost before the end."""
    left: list[str] = []
    reason = Item.structure(
        Tag.REVOCATION_REASON,
        Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.CESSATION_OF_OPERATION),
    )
    for i, identifier in reversed(list(enumerate(made))):
        # Only an active object needs revoking; the result does not matter.
        try:
            client.revoke(unique_identifier=identifier, revocation_reason=reason)
        except KmipError:
            pass
        try:
            _destroy(client, identifier)
        except KmipError as error:
            if error.kind != Status.SERVER:
                # Nor were the ones before it destroyed.
                return left + list(made[: i + 1]), True
            # Destroyed already, with its key pair or by the check, or refused
            # and still there. Some servers still answer for the record of what
            # they destroyed.
            if not _is_not_there(error) and _exists(client, identifier):
                left.append(identifier)
    return left, False


Body = Callable[["Session", Any], bool]


class Session:
    """A connection in one configuration, and what the checks did with it.
    Checks use the methods, not the attributes."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.way = Way.STANDARD  # how the library behaves in the running attempt
        self._client: Client | None = None  # None until a step needs it
        self._reach = Reach()  # how the running check reaches the server
        self.records: list[Record] = []
        self._created: list[str] = []  # objects to destroy when the check ends
        # Users, groups and credentials (KMIP 3.0), destroyed after the rest.
        self._system: list[str] = []
        self._notes: list[str] = []  # of the running check
        self._counter = 0  # for names
        self._ran = False  # whether the last check ran (--suite and --only skip some)
        # The operations the server lists in Query, once asked; empty if it
        # does not say.
        self._operations: list[str] | None = None
        self.left_behind: list[str] = []  # objects that could not be destroyed
        self._failure: Outcome | None = None  # of the running attempt

    def close(self) -> None:
        """Closes the connection."""
        self._drop_client()

    @property
    def version(self) -> int:
        """The KMIP version of the session (`Version`)."""
        return self.config.version

    def server_is(self, product: str) -> bool:
        """Whether --vendor says the server is this product ("cosmian")."""
        return vendor_is(product)

    # ---- The connection ---------------------------------------------------

    def _drop_client(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def client(self) -> Client | None:
        """The client, connecting first if there is no connection. None, with
        the failure recorded, if it cannot connect."""
        if self._client is None:
            try:
                self._client = transport_connect(
                    self.config.transport, self.config.version, self.way, self._reach
                )
            except KmipError as error:
                # A check that reaches the server in another way may fail to
                # connect without the server being out of reach.
                step = "connect" if self._reach == Reach() else "connect as the check asks"
                self._set_failure(
                    _at(Kind.TRANSPORT, step, "transport error", error.message or "no details")
                )
        return self._client

    def another_client(self, way: Way) -> Client:
        """Another connection, that no check inherits."""
        return transport_connect(self.config.transport, self.config.version, way)

    def options(self) -> Options:
        """How this check connects, for one that wants a pool or says more of the
        connection."""
        return transport_options(self.config.transport, self.config.version, self.way)

    def reconnect(self) -> None:
        """Forgets the connection, so that the next request opens a clean one."""
        self._drop_client()

    def reach(self, reach: Reach) -> None:
        """Reaches the server as `reach` says until the check ends, on a new
        connection."""
        self._reach = reach
        self._drop_client()

    def _reach_as_the_run(self) -> None:
        """Back to the options of the run, after a check that changed them."""
        if self._reach != Reach():
            self._reach = Reach()
            self._drop_client()

    def with_credential(self, credential: Item) -> bool:
        """Sends every request from now on with `credential` (a Credential
        structure) too, on a new connection that the next check does not
        inherit."""
        self._drop_client()
        client = self.client()
        if client is None:
            return False
        try:
            client.add_credential(credential)
        except KmipError as error:
            return self.fail_step("Credential", error)
        return True

    # ---- Sending ---------------------------------------------------------------

    def go(self, step: str, request: Request[_R], call: Call | None = None) -> _R | None:
        """Sends one operation and settles its result: the response if the
        server did it. If it is None the failure is recorded, with `step`
        naming the request."""
        client = self.client()
        if client is None:
            return None
        try:
            return client.send(request, call)
        except KmipError as error:
            if is_transport_failure(error.kind):
                # The connection may be unusable: the next request opens another.
                self._drop_client()
            self.fail_step(step, error)
            return None

    # ---- Failures --------------------------------------------------------------

    def _set_failure(self, failure: Outcome) -> None:
        """Records the failure of the running attempt. Only the first one
        counts: what comes after it is its consequence."""
        if self._failure is None:
            self._failure = failure

    def fail_step(self, step: str, error: KmipError) -> bool:
        """Records what a failed call means, for the checks that talk to the
        client themselves (batches). Always returns False."""
        self._set_failure(classify(step, error))
        return False

    def fail_refused(self, step: str, reason: int, message: str | None) -> bool:
        """Records that the server refused `step` with this Result Reason (0:
        none) and Result Message, for the checks that read the response
        message themselves. Always returns False."""
        self._set_failure(_refused(step, reason, message))
        return False

    def fail_wrong(self, what: str) -> bool:
        """Fails the check: everything was exchanged and the result is not
        what it must be. Always returns False."""
        self._set_failure(_wrong(what))
        return False

    def fail_library(self, step: str, what: str) -> bool:
        """Fails the check: the library cannot read what `step` answered.
        Always returns False."""
        self._set_failure(_at(Kind.LIBRARY, step, "library error", what))
        return False

    def fail_not_in_version(self, what: str) -> bool:
        """Fails the check: what it sends does not exist in the KMIP version
        of the session. Always returns False."""
        self._set_failure(Outcome(Kind.NOT_IN_VERSION, f"not in this version: {what}"))
        return False

    def fail_not_run(self, why: str) -> bool:
        """Ends a check that finds, once it began, that it cannot be done.
        Always returns False."""
        self._set_failure(Outcome(Kind.NOT_RUN, f"not run: {why}"))
        return False

    def ensure(self, condition: bool, what: str) -> bool:
        """Fails the check with fail_wrong() unless `condition` holds; returns
        `condition`."""
        if not condition:
            self._set_failure(_wrong(what))
        return condition

    @property
    def failed(self) -> bool:
        """Whether the running attempt has a failure."""
        return self._failure is not None

    def was_refused(self) -> bool:
        """Whether the running attempt failed because the server refused a
        request."""
        return self._failure is not None and self._failure.kind is Kind.REFUSED

    def was_not_in_version(self) -> bool:
        """Whether it failed because its KMIP version does not have what it asks."""
        return self._failure is not None and self._failure.kind is Kind.NOT_IN_VERSION

    def refusal_step(self) -> str:
        """The step of that refusal."""
        if self._failure is None or self._failure.kind is not Kind.REFUSED:
            return ""
        return self._failure.step or ""

    def refusal_reason(self) -> str:
        """The name of the Result Reason of that refusal."""
        if self._failure is None or self._failure.kind is not Kind.REFUSED:
            return ""
        return self._failure.reason or ""

    def refusal_message(self) -> str:
        """The Result Message of that refusal."""
        failure = self._failure
        if failure is None or failure.kind is not Kind.REFUSED:
            return ""
        # The text of a refusal is "server refuses <step>: <reason>: <message>".
        before = len(f"server refuses {failure.step}: {failure.reason}: ")
        return failure.text[before:].removesuffix(_OF_A_CONSTRAINT)

    def was_library_error(self) -> bool:
        """Whether the running attempt failed in the library, not at the server."""
        return self._failure is not None and self._failure.kind is Kind.LIBRARY

    def forgive(self) -> None:
        """Forgets the failure of the running attempt: a check that expected
        it goes on."""
        self._failure = None

    def set_aside(self) -> Outcome | None:
        """Forgets the failure of the running attempt and gives it, for a
        check that has something to finish first; `put_back()` records it."""
        failure, self._failure = self._failure, None
        return failure

    def put_back(self, failure: Outcome | None) -> bool:
        """Records again a failure `set_aside()` gave, unless there is another
        by now. Returns True if it was None: there was no failure."""
        if failure is not None:
            self._set_failure(failure)
        return failure is None

    # ---- Names and notes -------------------------------------------------------

    def new_name(self) -> str:
        """A name no other object of this run has."""
        # The label without what a name is better without: "21TTLVTLS".
        label = "".join(c for c in self.config.label if c not in " /.")
        self._counter += 1
        return f"kmipkit-interop-{os.getpid()}-{label}-{self._counter}"

    def track(self, identifier: object) -> None:
        """Remembers an object to destroy when the check ends."""
        if isinstance(identifier, str):
            self._created.append(identifier)

    def track_system(self, identifier: object) -> None:
        """Remembers a user, a group or a credential to remove when the check
        ends. The standard does not say that Destroy does it, so where it is
        refused Obliterate is tried; one that neither removes is reported as
        left on the server, because it may let somebody in."""
        if isinstance(identifier, str):
            self._system.append(identifier)

    def leave(self, name: str) -> None:
        """Says that the server may have something, by a name: nothing is done
        to it, since what has that name was not seen."""
        self.left_behind.append(name)

    def note(self, text: str) -> None:
        """Adds a fact to the record of the running check."""
        self._notes.append(text)

    # ---- Running checks --------------------------------------------------------

    def _clean_up(self) -> None:
        """Destroys the objects of the check that just ended, whatever state
        they are in."""
        created, self._created = self._created, []
        system, self._system = self._system, []
        if not created and not system:
            return
        # A check may have left credentials on the connection, or broken it.
        if self._client is None:
            try:
                self._client = transport_connect(
                    self.config.transport, self.config.version, self.way
                )
            except KmipError:
                self.left_behind.extend(created + system)
                return
        client = self._client
        left, lost = destroy_all(client, created)
        self.left_behind.extend(left)
        if lost:
            self.left_behind.extend(system)
            self._drop_client()
            return
        # The last one made first: a user before its credential.
        for identifier in reversed(system):
            try:
                client.destroy(unique_identifier=identifier)
            except KmipError:
                try:
                    client.obliterate(unique_identifier=identifier)
                except KmipError:
                    self.left_behind.append(identifier)

    def _attempt(self, body: Body, argument: Any) -> Outcome:
        """Runs the body once and says how it went."""
        self.forgive()
        try:
            passed = body(self, argument)
        except Exception as error:  # noqa: BLE001 - a check never stops the run
            traceback.print_exc()
            self._set_failure(_wrong(f"the check raised {type(error).__name__}: {error}"))
            passed = False
        self._reach_as_the_run()
        failure, self._failure = self._failure, None
        if passed:
            return _PASS
        if failure is not None:
            return failure
        return _wrong("the check failed without saying why")

    def check(
        self,
        area: Area,
        row: str,
        variant: str,
        sent: str,
        body: Body,
        argument: Any = None,
        needs: Sequence[str] = (),
    ) -> None:
        """Runs one check and records its outcome; whatever it created is
        destroyed afterwards.

        It cannot be done without its `needs`, each an option of the run
        (`--to-host`) or an operation of the server (`Re-key`): if one is not
        there it is not run, and the record says which.

        The check is tried the standard way. If it does not pass, it is
        tried again the flexible way, from the start and on a new
        connection: passing either way is passing (the record says which),
        and only failing both is failing. Then the record is the flexible
        way's, the furthest the check got (the server could read what it was
        sent), and the standard way's failure is a note if it was another."""
        self._ran = asks(area, row)
        if not self._ran:
            return
        why = self._lacks(needs)
        if why is not None:
            self.not_run(area, row, variant, sent, why)
            return
        self._notes = []
        left = len(self.left_behind)
        result = self._attempt(body, argument)
        # What the standard does not have in this version, no option adds; nor
        # what the server lacks. Nor what was left other than it was: a second
        # time would take it for what there was.
        if not result.is_pass() and result.counts() and len(self.left_behind) == left:
            self._clean_up()
            self._notes = []
            self.way = Way.FLEXIBLE
            self._drop_client()
            flexible = self._attempt(body, argument)
            if flexible.is_pass():
                result = Outcome(
                    Kind.FLEXIBLE,
                    f"pass only the flexible way; the standard way: {result.text}",
                )
            else:
                # Both ways fail: the record is the flexible way's, the
                # furthest the check got, and the standard way's failure a
                # note if it was another.
                if flexible.kind is not result.kind or flexible.text != result.text:
                    self.note(f"the standard way: {result.text}")
                result = flexible
            self._clean_up()
            self.way = Way.STANDARD
            self._drop_client()
        if option("verbose") is not None or not result.is_pass():
            print(f"[{self.config.label}] {row} / {variant}: {result.text}", flush=True)
        self.records.append(Record(area, row, variant, sent, self.config, result, self._notes))
        self._notes = []
        self._clean_up()

    def not_run(self, area: Area, row: str, variant: str, sent: str, why: str) -> None:
        """Records that a check was not run, and why."""
        self._ran = asks(area, row)
        if not self._ran:
            return
        outcome = Outcome(Kind.NOT_RUN, f"not run: {why}")
        print(f"[{self.config.label}] {row} / {variant}: {outcome.text}", flush=True)
        self.records.append(Record(area, row, variant, sent, self.config, outcome))

    def _lacks(self, needs: Sequence[str]) -> str | None:
        """What is not there of what a check needs, as a sentence: the options
        first, since whoever runs this can give them."""
        options = [n for n in needs if n.startswith("--") and option(n[2:]) is None]
        if options:
            return f"needs {' and '.join(options)}"
        operations = [n for n in needs if not n.startswith("--")]
        listed = self._listed_operations() if operations else []
        # Nobody knows, and then everything is tried.
        missing = [n for n in operations if n not in listed] if listed else []
        return f"the server has no {', no '.join(missing)}, as Query says" if missing else None

    def _listed_operations(self) -> list[str]:
        """The operations of Query, by their names in KMIP; empty if the server
        does not say."""
        if self._operations is None:
            try:
                with self.another_client(Way.FLEXIBLE) as client:
                    answer = client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
                self._operations = [
                    self.enum_name(Tag.OPERATION, one) for one in answer.operations or ()
                ]
            except KmipError:
                self._operations = []
        return self._operations

    def also(self, area: Area, row: str) -> None:
        """Records, for another row, the outcome the last check had: one
        exchange can be the evidence for two tables."""
        table = table_of(area)
        if not self._ran or not any(asks_in(suite.key, table, row) for suite in SUITES):
            return
        last = self.records[-1]
        self.records.append(
            Record(area, row, last.variant, last.sent, last.config, last.outcome, list(last.notes))
        )

    # ---- Names -------------------------------------------------------------------

    @staticmethod
    def enum_name(tag: int, value: int) -> str:
        """The name the specification gives to `value` of the enumeration
        that tag `tag` holds ("Operation Not Supported"), or the number as
        0x00000000 when the value has no name. This is how the Rust library
        prints an enumeration value."""
        return value_name(tag, value) or f"0x{value:08X}"

    @staticmethod
    def tag_label(tag: int) -> str:
        """The name of a tag, or its number as 0x000000."""
        return tag_name(tag) or f"0x{tag:06X}"
