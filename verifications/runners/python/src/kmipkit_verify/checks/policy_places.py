"""Where the policies of `kmipkit_agility` are kept: in the KMS, in a folder
and signed, and in a central server that this program starts on its own
machine, with a certificate made here, and stops when the check ends. What is
kept in the KMS has the prefix of the run, and is destroyed.

The counterpart of verifications/runners/rust/src/checks/policy_places.rs: the same
checks, in the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import queue
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from kmipkit import Attributes, Item, Options
from kmipkit.constants import ObjectType, Tag
from kmipkit.operations import DestroyRequest, RegisterRequest
from kmipkit_agility import (
    AgilityError,
    CentralServer,
    Change,
    ChangeKind,
    CheckState,
    DeliveryAnswer,
    Guard,
    Mode,
    Policy,
    SigningKey,
    Source,
    Store,
    TrustedKey,
)

from .. import kit, local
from ..catalogue import Area
from ..harness import Session
from ..options import option
from .envelope import Stop, checked, ensure, need
from .policies import guarded, make, ours, policy_text, wrong

# How long a check waits for what goes through a connection of its own.
WAIT = timedelta(seconds=60)

# *Opaque Data Type* of a policy: of a vendor, since KMIP defines none.
POLICY_DATA_TYPE = 0x80000001


def _version(name: str, serial: int, length: int) -> str:
    """The policy of the checks, with a name and a number of version."""
    return policy_text(length).replace("name: interop", f"name: {name}\nserial: {serial}", 1)


@contextmanager
def _of_the_store(s: Session, name: str) -> Iterator[None]:
    """A step of the package that is no request of the check: what it says is a
    wrong result."""
    try:
        yield
    except AgilityError as error:
        raise wrong(s, f"{name}: {error}") from None


def _under(s: Session, guard: Guard, body: Callable[[], None]) -> None:
    if not guarded(s, guard, body):
        raise Stop


def _key_of(s: Session, guard: Guard, length: int) -> None:
    """A key of the recipe `dek`, which must have `length` bits."""
    key = str(make(s, guard, "dek", s.new_name()).unique_identifier)
    read = kit.attribute(s, key, Tag.CRYPTOGRAPHIC_LENGTH)
    if isinstance(read, kit.Failed):
        raise Stop
    ensure(
        s,
        read is not None and read.get_integer() == length,
        f"the key has {kit.item_line(read)}, the policy says {length}",
    )


def _expect_change(s: Session, changes: Sequence[Change], expected: ChangeKind) -> None:
    """What the store did with the one policy that changed."""
    ensure(
        s,
        [change.kind for change in changes] == [expected],
        f"the store says {changes}, not {expected.name}",
    )


# ---- In the KMS --------------------------------------------------------------------


def _in_the_kms(s: Session) -> None:
    name = s.new_name()
    first = _publish(s, name, _version(name, 1, 128))
    # Without `every` it is read again when the check says.
    with (
        _of_the_store(s, "the store"),
        Store(Source.kmip(s.options(), [name])) as store,
        store.guard(Mode.ENFORCE) as guard,
    ):
        _under(s, guard, lambda: _key_of(s, guard, 128))
        # A name is of one object: the old one goes before.
        need(s.go("Destroy", DestroyRequest(unique_identifier=first)))
        _publish(s, name, _version(name, 2, 256))
        _expect_change(s, store.refresh(), ChangeKind.APPLIED)
        _under(s, guard, lambda: _key_of(s, guard, 256))


def _publish(s: Session, name: str, text: str) -> str:
    """Keeps a policy in the server under exactly this name."""
    policy = Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, text.encode()),
    )
    # Not kit.register, which adds a name of its own.
    kept = need(
        s.go(
            "Register a policy",
            RegisterRequest(
                object_type=ObjectType.OPAQUE_OBJECT,
                attributes=Attributes().add_name(name),
                object=policy,
            ),
        )
    )
    s.track(kept.unique_identifier)
    return str(kept.unique_identifier)


# ---- Signed ------------------------------------------------------------------------


def _signed(s: Session) -> None:
    pair = Ed25519PrivateKey.generate()
    private = pair.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = pair.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with (
        tempfile.TemporaryDirectory() as folder,
        _of_the_store(s, "the store"),
        SigningKey(private) as key,
        TrustedKey(public) as trusted,
    ):
        file = Path(folder, "interop.yaml")

        def write(text: str) -> None:
            file.write_text(text, encoding="utf-8")

        first = key.sign(_version("interop", 1, 128))
        write(first)
        with (
            Store(Source.folder(folder), signed_by=[trusted]) as store,
            store.guard(Mode.ENFORCE) as guard,
        ):

            def body() -> None:
                _key_of(s, guard, 128)
                # Changed by someone who has not the key.
                write(first.replace("at_least: 128", "at_least: 64"))
                _expect_change(s, store.refresh(), ChangeKind.INVALID)
                write(key.sign(_version("interop", 2, 256)))
                _expect_change(s, store.refresh(), ChangeKind.APPLIED)
                _key_of(s, guard, 256)
                # The first one again: well signed, and older.
                write(first)
                _expect_change(s, store.refresh(), ChangeKind.INVALID)
                _key_of(s, guard, 256)

            _under(s, guard, body)


def _signed_by_the_user(s: Session) -> None:
    begin = "-----BEGIN PUBLIC KEY-----"
    path = Path(option("policy") or "")
    texts = Path(option("policy-signers") or "").read_text(encoding="utf-8").split(begin)[1:]
    signers: list[TrustedKey] = []
    try:
        with _of_the_store(s, "a key of --policy-signers"):
            for text in texts:
                signers.append(TrustedKey(f"{begin}{text}".encode()))
        if not path.is_dir():
            with _of_the_store(s, "the policy"):
                Policy.from_signed_yaml(path.read_text(encoding="utf-8"), signers).close()
            return
        # None signs nothing: a store that asks for no signature is not this check.
        ensure(s, bool(signers), "--policy-signers has no public key")
        with (
            _of_the_store(s, "the policies"),
            Store(Source.folder(path), signed_by=signers) as store,
            store.guard(Mode.ENFORCE),
        ):
            policies = store.policies()
            for one in policies:
                one.policy.close()
            s.note(f"{len(policies)} policies")
    finally:
        for signer in signers:
            signer.close()


# ---- The central server ------------------------------------------------------------


def _wait_for(s: Session, why: str, done: Callable[[], bool]) -> None:
    until = time.monotonic() + WAIT.total_seconds()
    while not done():
        ensure(s, time.monotonic() < until, why)
        time.sleep(0.05)


@contextmanager
def _central(
    s: Session, folder: str
) -> Iterator[tuple[CentralServer, Store, Guard, queue.Queue[Change]]]:
    """A central server of this program, on its own machine, and a store that
    listens to it."""
    clients = 'format: 1\nclients:\n  - cn: "*"\n    policies: [interop]\n'
    Path(folder, "clients.yaml").write_text(clients, encoding="utf-8")
    certificate, key = local.of_this_machine()
    changes: queue.Queue[Change] = queue.Queue()
    with (
        _of_the_store(s, "the central server"),
        CentralServer(
            folder,
            certificate_pem=certificate,
            key_pem=key,
            ca_pem=certificate,
            address="127.0.0.1:0",
            every=timedelta(milliseconds=200),
        ) as server,
    ):
        connection = Options(
            host="127.0.0.1",
            port=server.port,
            ca_pem=certificate,
            certificate_pem=certificate,
            key_pem=key,
        )
        # Before the listener is set: the first version is no change.
        with Store(Source.central(connection)) as store, store.guard(Mode.ENFORCE) as guard:
            store.on_change(changes.put)
            _wait_for(
                s,
                "the program does not listen to the central server",
                lambda: any(client.listening for client in server.clients()),
            )
            yield server, store, guard, changes


def _pushed(s: Session) -> None:
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "interop.yaml")
        file.write_text(_version("interop", 1, 128), encoding="utf-8")
        with _central(s, folder) as (server, _, guard, changes):

            def body() -> None:
                _key_of(s, guard, 128)
                # Whole at once: the server reads the folder by itself.
                new = Path(folder, ".interop.yaml.new")
                new.write_text(_version("interop", 2, 256), encoding="utf-8")
                new.replace(file)
                try:
                    change = changes.get(timeout=WAIT.total_seconds())
                except queue.Empty:
                    raise wrong(
                        s, f"the new version did not arrive: nothing in {WAIT.seconds} seconds"
                    ) from None
                _expect_change(s, [change], ChangeKind.APPLIED)
                _key_of(s, guard, 256)

            _under(s, guard, body)
            _wait_for(
                s,
                "the central server has no answer of the program",
                lambda: any(
                    delivery.answer is DeliveryAnswer.APPLIED
                    for client in server.clients()
                    for delivery in client.deliveries
                ),
            )


def _what_it_can(s: Session) -> None:
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "interop.yaml")
        file.write_text(_version("interop", 1, 256), encoding="utf-8")
        with _central(s, folder) as (server, store, _, _):
            store.check_with("this server", s.options())
            with _of_the_store(s, "the question"):
                answers = server.check(_version("next", 1, 256), "*", WAIT)
            ensure(s, len(answers) == 1, f"{len(answers)} programs answer")
            outcome = answers[0].outcome
            ensure(
                s,
                outcome.state is CheckState.CHECKED,
                f"the program answers {outcome.state.value}: {outcome.why}",
            )
            checks = outcome.connections
            ensure(s, len(checks) == 1, f"{len(checks)} connections answer")
            report = checks[0].report
            if report is None:
                raise wrong(s, f"the Query of the program: {checks[0].error}")
            for recipe in report.recipes:
                s.note(f"{recipe.recipe}: {recipe.can.value} ({recipe.why})")
            # What it says of each is compared with the server in the row
            # "Policy: whether the server can make its keys".
            ensure(
                s,
                len(report.recipes) == 3,
                f"it answers for {len(report.recipes)} recipes, not 3",
            )


def run(s: Session) -> None:
    # [agility-store/a-policy-kept-in-the-kms-and-its-new]
    # A policy that is kept in the KMS is read from there by its name, and so is the one that takes
    # its place: each makes the keys it says.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="OpaqueObject"/>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <OpaqueObject>
    #       <OpaqueDataType type="Enumeration" value="0x80000001"/>
    #       <OpaqueDataValue type="ByteString" value="(bytes)"/>
    #     </OpaqueObject>
    #   </RequestPayload>
    ours(
        s,
        Area.STORE,
        "Store: a policy kept in the KMS, and its new version",
        "an Opaque Object, found by its Name",
        "Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); "
        "Destroy; Register (the new version); Locate and Get; Create (AES-256)",
        checked(_in_the_kms),
    )
    # [agility-store/signed-policies-only]
    # Only policies signed by who may are taken: one that was changed without the key is refused,
    # and so is one older than the last.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="128"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString"
    #             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    #       </ApplicationSpecificInformation>
    #       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    #     </Attributes>
    #   </RequestPayload>
    ours(
        s,
        Area.STORE,
        "Store: signed policies only",
        "a folder; one changed without the key, and an older one, are refused",
        "Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)",
        checked(_signed),
    )
    # [agility-store/the-policies-of-policy-are-signed]
    # The policies of --policy are signed with a key of --policy-signers.
    # No message here: nothing is sent.
    s.check(
        Area.STORE,
        "Store: the policies of --policy are signed",
        "with a key of --policy-signers",
        "nothing",
        checked(_signed_by_the_user),
        needs=("--policy", "--policy-signers"),
    )
    # [agility-central/a-policy-and-its-new-version-reach]
    # A program that takes its policies from a central server makes its keys as they say, and as the
    # new version says when the server sends it.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="128"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString"
    #             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    #       </ApplicationSpecificInformation>
    #       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    #     </Attributes>
    #   </RequestPayload>
    ours(
        s,
        Area.CENTRAL,
        "Central: a policy and its new version reach the program",
        "a central server on this machine, which pushes the version",
        "Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the "
        "central server is not the KMS",
        checked(_pushed),
    )
    # [agility-central/what-the-kms-of-a-program-can-make]
    # The central server asks the program what its KMS can make, and has the answer for each recipe.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Query"/>
    #   <RequestPayload>
    #     <QueryFunction type="Enumeration" value="QueryOperations"/>
    #     <QueryFunction type="Enumeration" value="QueryObjects"/>
    #     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    #   </RequestPayload>
    ours(
        s,
        Area.CENTRAL,
        "Central: what the KMS of a program can make",
        "asked by a central server on this machine",
        "Query, sent by the program when the central server asks it",
        checked(_what_it_can),
    )
