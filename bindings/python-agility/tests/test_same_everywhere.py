"""What every language does the same: the same failures, and nothing lost."""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from kmipkit import Client, CryptographicParameters, Id, Item, Send
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    KeyPurpose,
    Operation,
    Tag,
    Version,
)

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    Encrypted,
    Guard,
    KeySignature,
    Mode,
    Policy,
    SignWith,
    certificates,
    renew_certificate,
)
from kmipkit_agility._owned import ms as _ms
from kmipkit_agility.migration import (
    encrypted_of,
    encrypted_to_c,
    keeping,
    signature_of,
    signature_to_c,
)

from .conftest import Server
from .test_agility import options
from .test_migration import policy
from .test_rotation import connected, make


def test_common_agility_two_policies_do_not_sign_together(server: Server) -> None:
    """Each version of the policies has one of the two recipes, and none of
    them says to sign with both: a change between the two keys does not mix
    them."""

    def only(guard: Guard, recipe: str) -> None:
        with Policy.from_yaml(
            f"format: 1\nname: payments\nrecipes:\n  {recipe}:\n    object_type: Key Pair\n"
        ) as one:
            guard.set_policy(one)

    with connected(server, server.pairs) as (guard, client):
        policy(guard)
        make(guard, client, "signing", "python-versions-one")
        make(guard, client, "classic", "python-versions-two")
        only(guard, "signing")
        sent: list[int | None] = []

        def changes(message: Item) -> Any:
            operation = message.find(Tag.OPERATION)
            sent.append(operation.get_enumeration() if operation else None)
            only(guard, "classic")
            return Send()

        client.set_request_hook(changes)
        with pytest.raises(AgilityError) as refused:
            guard.sign_dual(
                client,
                (
                    SignWith("signing", "python-versions-one"),
                    SignWith("classic", "python-versions-two"),
                ),
                b"contract",
            )
        assert refused.value.status == agility.REFUSED, refused.value
        assert sent and Operation.SIGN not in sent


def test_common_agility_reference_stays_one(server: Server) -> None:
    """A server of KMIP 3.0 that names what it finds by reference wants it back so."""
    text = (
        "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
        "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n"
        "  signing:\n    object_type: Key Pair\n"
        "    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}\n"
    )
    references = options(server, port=server.another("references"), version=Version.V3_0)
    with (
        Policy.from_yaml(text) as one,
        Guard(one, Mode.ENFORCE) as guard,
        Client(references) as client,
    ):
        key = guard.create_key(client, "dek", "orders").unique_identifier
        assert isinstance(key, Id)
        assert key == Id.reference(str(key))
        client.activate(key)
        assert guard.key(client, "orders") == key
        gcm = CryptographicParameters(
            block_cipher_mode=BlockCipherMode.GCM, tag_length=16, random_iv=True
        ).to_item()
        kept = Encrypted.of(client.encrypt(key, b"data", cryptographic_parameters=gcm))
        assert (kept.unique_identifier, kept.reference) == (str(key), True)
        rotated = guard.rotate(client, "dek", "orders")
        assert rotated.replaced.unique_identifier == key
        assert rotated.created.unique_identifier == guard.key(client, "orders")
        # The public key of a pair is found by a link, and named as the pair is.
        pair = guard.create_key(client, "signing", "contracts")
        for each in (pair.unique_identifier, pair.public_key):
            assert each is not None
            client.activate(each)
        rotated = guard.rotate(client, "signing", "contracts")
        assert (rotated.replaced.public_key, rotated.problems) == (pair.public_key, [])
        assert isinstance(rotated.created.public_key, Id)
        assert all(isinstance(one.unique_identifier, Id) for one in guard.inventory(client).keys)
        web = next(
            one for one in certificates(client, timedelta(0)).certificates if one.names == ["web"]
        )
        renewed = renew_certificate(client, web.unique_identifier)
        assert renewed.replaced.unique_identifier == web.unique_identifier
        assert isinstance(renewed.created.unique_identifier, Id)
        # A key the program names so arrives so: the server wants no other.
        made, other = str(key), str(guard.create_key(client, "dek", "others").unique_identifier)

        def refused(reference: bool) -> str:
            both = (
                KeySignature(made, b"one", reference=reference),
                KeySignature(other, b"other", reference=reference),
            )
            with pytest.raises(AgilityError) as why:
                guard.verify_dual(client, b"contract", both)
            assert why.value.status == agility.NOT_VERIFIED
            return str(why.value)

        assert "given as a reference" in refused(False)
        assert "of one kind" in refused(True)
        with pytest.raises(ValueError, match="not a NAME"):
            renew_certificate(client, Id.name(made))


def test_common_agility_link_by_name(server: Server) -> None:
    """The links of a server of KMIP 3.0 may say the name of the object they lead to."""
    links = options(server, port=server.another("links-by-name"), version=Version.V3_0)
    with Client(links) as client:
        found = certificates(client, timedelta(0)).certificates
        web = next(one for one in found if one.names == ["web"])
        first, again = (renew_certificate(client, web.unique_identifier) for _ in range(2))
        for renewed in (first, again):
            assert renewed.problems == []
            assert renewed.created.public_key == renewed.replaced.public_key
            assert renewed.replaced.replaced_by == first.created.unique_identifier
        assert again.created.unique_identifier == first.created.unique_identifier


@pytest.mark.parametrize("reference", [False, True])
def test_what_a_step_gives_says_if_its_key_is_a_reference(reference: bool) -> None:
    """The identifier is a text always, and goes back as it came."""
    signature = KeySignature("a", b"one", reference=reference)
    encrypted = Encrypted("a", b"data", reference=reference)
    with keeping() as keep:
        assert signature_of(signature_to_c(signature, keep)) == signature
        assert encrypted_of(encrypted_to_c(encrypted, keep)) == encrypted


def test_common_agility_name_with_a_zero() -> None:
    """Two recipes whose names C would cut into one."""
    with pytest.raises(AgilityError, match="zero character") as refused:
        Policy.from_yaml('format: 1\nname: "a\\0b"\n')
    assert refused.value.status == agility.INVALID_POLICY


def test_a_duration_is_not_a_millisecond_less() -> None:
    assert [_ms(timedelta(milliseconds=ms)) for ms in range(3000)] == list(range(3000))


def test_two_listeners_do_not_wait_for_each_other(server: Server) -> None:
    """Each asks for a change of the other's, while both run and other threads
    wait for each of them to end, to change it."""
    both = threading.Barrier(2)
    said: queue.Queue[object] = queue.Queue()

    def changes(own: Guard, other: Guard) -> Callable[[object], None]:
        def listener(_: object) -> None:
            threading.Thread(target=own.on_finding, args=(None,), daemon=True).start()
            time.sleep(0.2)
            both.wait(10)
            try:
                other.on_finding(None)
                said.put(None)
            except AgilityError as refused:
                said.put(refused.status)

        return listener

    def send(guard: Guard) -> None:
        with Client(options(server, request_hook=guard.hook)) as client:
            client.create_symmetric_key(CryptographicAlgorithm.AES, 128, KeyPurpose.ENCRYPT)

    text = (
        "format: 1\nname: orders\nrules:\n"
        "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n"
    )
    with Policy.from_yaml(text) as one:
        guards = Guard(one, Mode.WARN), Guard(one, Mode.WARN)
    guards[0].on_finding(changes(guards[0], guards[1]))
    guards[1].on_finding(changes(guards[1], guards[0]))
    sending = [threading.Thread(target=send, args=(guard,), daemon=True) for guard in guards]
    for thread in sending:
        thread.start()
    assert [said.get(timeout=10), said.get(timeout=10)] == [agility.INVALID_ARGUMENT] * 2
    # Before the server of the test ends.
    for thread in sending:
        thread.join(30)
    for guard in guards:
        guard.close()
