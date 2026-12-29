"""Migration, re-encryption and two signatures (decision 0040), with the
client of the core's package."""

from __future__ import annotations

import gc
import signal
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from kmipkit import (
    Client,
    CryptographicParameters,
    Id,
    Item,
    KmipError,
    Options,
    Request,
    RevocationReason,
)
from kmipkit.constants import (
    BlockCipherMode,
    CredentialType,
    HashingAlgorithm,
    Operation,
    RevocationReasonCode,
    State,
    Tag,
)
from kmipkit.operations import EncryptResponse

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    Encrypted,
    Guard,
    KeySignature,
    Mode,
    OldKey,
    Policy,
    Rotated,
    RotationProblemKind,
    SignatureCheck,
    SignatureState,
    SignWith,
    Source,
    _owned,
)
from kmipkit_agility.errors import checks_of
from kmipkit_agility.migration import keeping, parameters

from .conftest import Server
from .test_rotation import Between, Stopped, by_hand, connected, make

VALID, INVALID = SignatureCheck(SignatureState.VALID), SignatureCheck(SignatureState.INVALID)


def stopping(client: Client, number: int) -> Any:
    """A client that fails from the request `number` on."""

    def stop(request: Request[Any]) -> None:
        del request
        if len(through.sent) >= number:
            raise Stopped("the program stopped")

    through: Any = Between(client, stop)
    return through


def interrupting(client: Client, number: int) -> Any:
    """A client interrupted while the request `number` after the one that
    makes the key is answered."""

    def answered(payload: Item) -> Item:
        if Operation.CREATE in through.sent and since(through) == number:
            signal.raise_signal(signal.SIGINT)
        return payload

    through: Any = Between(client, after=answered)
    return through


def since(through: Any) -> int:
    """How many requests went after the one that makes the key."""
    after = through.sent[through.sent.index(Operation.CREATE) + 1 :]
    return len(after)


def policy(guard: Guard, length: int = 256, signature: str = "Ed25519") -> None:
    """Puts a policy in force: before it changes, 128 and ECDSA."""
    text = f"""\
format: 1
name: payments
serial: {length}
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: {length}
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: {signature}, Cryptographic Length: 256}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  classic:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 2048}}
"""
    with Policy.from_yaml(text) as made:
        guard.set_policy(made)


def old_key(guard: Guard, client: Client, recipe: str, name: str) -> str | Id:
    """A key made before the policy changed, which it does then."""
    policy(guard, 128, "ECDSA")
    key = make(guard, client, recipe, name)
    policy(guard)
    return key


def failed(task: Callable[[], object], status: int) -> AgilityError:
    with pytest.raises(AgilityError) as raised:
        task()
    assert raised.value.status == status, raised.value
    return raised.value


def test_a_key_is_replaced_and_found_by_its_name(server: Server) -> None:
    with connected(server, server.pairs) as (guard, client):
        for recipe in ("dek", "signing"):
            name = f"python-migrated-{recipe}"
            old = old_key(guard, client, recipe, name)
            migrated = guard.migrate(client, recipe, name)
            assert migrated is not None and migrated.problems == []
            assert (migrated.state, migrated.replaced_state) == (State.ACTIVE, State.ACTIVE)
            assert migrated.replaced.unique_identifier == old
            assert (migrated.created.public_key is None) == (recipe == "dek")
            assert guard.key(client, name) == migrated.created.unique_identifier
            assert guard.migrate(client, recipe, name) is None
        failed(lambda: guard.migrate(client, "dek", "python-nobody"), agility.NOT_FOUND)


@pytest.mark.parametrize("recipe", ["dek", "signing"])
def test_a_migration_stopped_at_each_request_goes_on(server: Server, recipe: str) -> None:
    """Before the key is made the program's own error comes back; after it,
    the new key. Then it goes on with the same one, or says which there are."""
    makes = Operation.CREATE if recipe == "dek" else Operation.CREATE_KEY_PAIR
    before = unfinished = continued = 0
    with connected(server, server.pairs) as (guard, client):
        for number in range(100):
            name = f"python-{recipe}-{number}"
            old = old_key(guard, client, recipe, name)

            through = stopping(client, number)
            try:
                migrated = guard.migrate(through, recipe, name)
            except Stopped:
                assert makes not in through.sent
                assert guard.key(client, name) == old
                before += 1
                continue
            assert migrated is not None and makes in through.sent
            new = migrated.created.unique_identifier
            if not migrated.problems:
                break
            assert any("the program stopped" in problem.message for problem in migrated.problems)
            kinds = [problem.kind for problem in migrated.problems]
            if RotationProblemKind.NAME_NOT_MOVED not in kinds:
                assert guard.key(client, name) == new
                continue
            try:
                again = guard.migrate(client, recipe, name)
            except AgilityError as why:
                assert why.status == agility.UNFINISHED and why.unfinished is not None
                assert why.unfinished.named == old
                assert (why.unfinished.replaced, why.unfinished.waiting) == ([old], [new])
                assert str(old) in str(why) and why.checks is None
                unfinished += 1
                continue
            assert again is None or again.created.unique_identifier == new
            assert guard.key(client, name) == new
            continued += 1
    assert before >= 3 and unfinished >= 1 and continued >= 2


def gcm() -> Item:
    return CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM, tag_length=16, random_iv=True
    ).to_item()


ORDER = b"order 1: 3 pens, and more than sixteen bytes"


def encrypted(guard: Guard, client: Client, name: str) -> Encrypted:
    """What the key of before encrypted, with the key migrated since."""
    old = old_key(guard, client, "dek", name)
    answer = client.encrypt(
        old,
        ORDER,
        cryptographic_parameters=gcm(),
        authenticated_encryption_additional_data=b"shelf 7",
    )
    kept = Encrypted.of(
        answer,
        authenticated_encryption_additional_data=b"shelf 7",
        cryptographic_parameters=gcm(),
    )
    assert kept.unique_identifier == old and kept.authenticated_encryption_tag
    failed(lambda: guard.reencrypt(client, "dek", name, kept), agility.NOT_AS_RECIPE)
    assert guard.migrate(client, "dek", name) is not None
    return kept


def read(client: Client, data: Encrypted) -> bytes | None:
    return client.decrypt(
        data.unique_identifier,
        data.data,
        cryptographic_parameters=data.cryptographic_parameters,
        iv_counter_nonce=data.iv_counter_nonce,
        authenticated_encryption_tag=data.authenticated_encryption_tag,
        authenticated_encryption_additional_data=data.authenticated_encryption_additional_data,
    ).data


def test_data_is_encrypted_again_inside_the_server(server: Server) -> None:
    with connected(server, server.pairs) as (guard, client):
        kept = encrypted(guard, client, "python-inside")
        through: Any = Between(client)
        messages: list[int] = []

        def seen(message: Item) -> Any:
            messages.append(len(message.children(Tag.BATCH_ITEM)))
            return guard.decide(message)

        client.set_request_hook(seen)
        moved = guard.reencrypt(
            through, "dek", "python-inside", kept, cryptographic_parameters=gcm()
        )
        client.set_request_hook(guard.hook)
        # Two requests, and four, in one message, which the hook saw once.
        assert sorted(messages)[-3:] == [2, 2, 4] and sum(messages) == len(through.sent)
        assert moved is not None
        assert moved.unique_identifier == guard.key(client, "python-inside")
        assert moved.authenticated_encryption_additional_data == b"shelf 7"
        assert moved.cryptographic_parameters == gcm()
        assert moved.data != kept.data and read(client, moved) == ORDER
        # That key did it already.
        again = guard.reencrypt(client, "dek", "python-inside", moved)
        assert again is None
        # The server refuses data that is not whole: the client's own error.
        wrong = replace(kept, authenticated_encryption_tag=b"no, not this tag")
        for through_the_client in (False, True):
            with pytest.raises(KmipError, match="the tag is not of this data"):
                guard.reencrypt(
                    client,
                    "dek",
                    "python-inside",
                    wrong,
                    cryptographic_parameters=gcm(),
                    through_the_client=through_the_client,
                )
        assert "pens" not in repr(moved) and repr(moved.data) not in repr(moved)


def test_the_plaintext_comes_only_if_the_program_says_so(server: Server) -> None:
    with connected(server, server.forgets) as (guard, client):
        kept = encrypted(guard, client, "python-through")
        through: Any = Between(client)
        failed(
            lambda: guard.reencrypt(
                through, "dek", "python-through", kept, cryptographic_parameters=gcm()
            ),
            agility.PLAINTEXT_NEEDED,
        )
        moved = guard.reencrypt(
            through,
            "dek",
            "python-through",
            kept,
            cryptographic_parameters=gcm(),
            through_the_client=True,
        )
        assert moved is not None and read(client, moved) == ORDER
        answer = client.encrypt(kept.unique_identifier, ORDER, cryptographic_parameters=gcm())
        with pytest.raises(ValueError):
            Encrypted.of(replace(answer, data=None))


def test_data_without_a_tag_is_wrong(server: Server) -> None:
    # The first server authenticates nothing, so nor the additional data.
    with connected(server) as (guard, client):
        old = old_key(guard, client, "dek", "python-wrong")
        data = client.encrypt(old, ORDER).data
        assert data is not None and guard.migrate(client, "dek", "python-wrong") is not None
        kept = Encrypted(str(old), data, authenticated_encryption_additional_data=b"shelf 7")
        for through in (False, True):
            failed(
                lambda through=through: guard.reencrypt(  # type: ignore[misc]
                    client, "dek", "python-wrong", kept, through_the_client=through
                ),
                agility.REFUSED,
            )
            # Also if the program says that this key encrypts without one.
            failed(
                lambda through=through: guard.reencrypt(  # type: ignore[misc]
                    client,
                    "dek",
                    "python-wrong",
                    kept,
                    through_the_client=through,
                    old_keys=[OldKey(str(old))],
                ),
                agility.WRONG_DATA,
            )


def test_two_signatures(server: Server) -> None:
    with connected(server, server.pairs) as (guard, client):
        policy(guard)
        one = make(guard, client, "signing", "python-one")
        make(guard, client, "classic", "python-two")
        sha256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256).to_item()
        keys = (SignWith("signing", "python-one"), SignWith("classic", "python-two", sha256))
        text = b"contract 1"
        failed(lambda: guard.sign_dual(client, (keys[0], keys[0]), text), agility.REFUSED)
        signed = guard.sign_dual(client, keys, text)
        first, second = signed
        assert first.public_key == guard.key(client, "python-one-public")
        assert (first.cryptographic_parameters, second.cryptographic_parameters) == (None, sha256)
        assert guard.verify_dual(client, text, signed) == (VALID, VALID)
        again = by_hand(guard.sign_dual_steps(client.version, keys, text), client)
        checked = guard.verify_dual_steps(client.version, text, again)
        assert by_hand(checked, client) == (VALID, VALID)

        def refused(pair: tuple[KeySignature, KeySignature], **options: bool) -> Any:
            why = failed(
                lambda: guard.verify_dual(client, text, pair, **options), agility.NOT_VERIFIED
            )
            assert why.unfinished is None
            return why.checks

        altered = (first, replace(second, signature=b"no"))
        assert refused(altered) == (VALID, INVALID)
        assert guard.verify_dual(client, text, altered, one_is_enough=True) == (VALID, INVALID)
        # The same one twice: none is looked at.
        assert refused((first, first), one_is_enough=True) is None

        with Policy.from_yaml(
            "format: 1\nname: strict\nrules:\n  - rule: no-rsa\n"
            "    field: Cryptographic Algorithm\n    deny: [RSA]\n"
        ) as strict:
            guard.set_policy(strict)
        checks = refused(signed)
        assert checks[1].state is SignatureState.DENIED and "no-rsa" in checks[1].why
        assert guard.verify_dual(client, text, signed, accept_denied=True) == (VALID, VALID)
        policy(guard)

        # More than a TTLV message has by default, and nothing.
        for data in (bytes((16 << 20) + 1), b""):
            pair = guard.sign_dual(client, keys, data)
            assert guard.verify_dual(client, data, pair) == (VALID, VALID)
        nothing: Any = None
        missing = replace(second, signature=nothing)
        failed(lambda: guard.verify_dual(client, text, (first, missing)), agility.INVALID_ARGUMENT)

        # The private key alone, whatever is accepted.
        reason = RevocationReason(RevocationReasonCode.KEY_COMPROMISE)
        client.revoke(one, reason.to_item())
        checks = refused(signed, accept_denied=True, without_private_key=True)
        assert checks[0].state is SignatureState.UNKNOWN and "Compromised" in checks[0].why
        assert checks[1] == VALID


def test_a_check_of_a_newer_library_is_not_valid() -> None:
    states = [check.state for number in (0, 5, 99) for check in checks_of([number, 2], [None, b""])]
    assert states == [SignatureState.UNKNOWN, SignatureState.INVALID] * 3


def test_ctrl_c_carries_the_new_key(server: Server) -> None:
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with connected(server, server.pairs) as (guard, client):
            # At each request from the one that makes the key to the last.
            for number in range(100):
                name = f"python-ctrl-c-{number}"
                old_key(guard, client, "dek", name)
                through = interrupting(client, number)
                try:
                    guard.migrate(through, "dek", name)
                    break
                except KeyboardInterrupt as interrupted:
                    rotated: Rotated = interrupted.rotated  # type: ignore[attr-defined]
                assert rotated.created.unique_identifier
                assert since(through) == number, "nothing is sent after it"
            assert number >= 8

            # The others made nothing: they end at once.
            kept = encrypted(guard, client, "python-ctrl-c")
            asked: list[int] = []

            def hook(message: Item) -> Any:
                asked.append(len(message.children(Tag.BATCH_ITEM)))
                if asked[-1] > 1:
                    signal.raise_signal(signal.SIGINT)
                return guard.decide(message)

            client.set_request_hook(hook)
            with pytest.raises(KeyboardInterrupt) as stopped:
                guard.reencrypt(
                    client, "dek", "python-ctrl-c", kept, cryptographic_parameters=gcm()
                )
            assert asked[-1] == 2 and not hasattr(stopped.value, "rotated")
    finally:
        signal.signal(signal.SIGINT, before)


def test_a_guard_closed_under_way_does_not_lose_the_new_key(server: Server) -> None:
    with connected(server, server.pairs) as (guard, client):
        kept = encrypted(guard, client, "python-closed")
        old_key(guard, client, "dek", "python-closed-too")

        def close(request: Request[Any]) -> None:
            del request
            if Operation.CREATE in through.sent:
                guard.close()
                gc.collect()

        through: Any = Between(client, close)
        migrated = guard.migrate(through, "dek", "python-closed-too")
        # Closed, its hook refuses the rest; the migration has its own.
        assert migrated is not None and migrated.created.unique_identifier
        assert any("closed" in problem.message for problem in migrated.problems)
        with pytest.raises(ValueError, match="closed"):
            guard.reencrypt(client, "dek", "python-closed", kept)


def test_what_names_no_key_is_refused() -> None:
    """A placeholder, an index or a name is not the identifier of a key."""
    for identifier in (Id.placeholder(), Id.index(1), Id.name("k"), Id.reference(""), "", None):
        answer = EncryptResponse(
            unique_identifier=identifier,
            data=b"data",
            iv_counter_nonce=None,
            correlation_value=None,
            authenticated_encryption_tag=None,
        )
        with pytest.raises(ValueError, match="does not name the key"):
            Encrypted.of(answer)


def test_the_copies_for_a_call_are_wiped_also_if_it_fails() -> None:
    with pytest.raises(LookupError), keeping() as keep:
        parameters(gcm(), keep)
        assert any(keep[0])
        raise LookupError
    assert not any(keep[0])


def test_nothing_that_cannot_be_wiped_is_made_of_a_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    """`Item.encode` gives a `bytes`, which nobody can overwrite."""

    def encode(item: Item, *given: object) -> bytes:
        raise AssertionError(f"a bytes of {item} {given}")

    credential = Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.USERNAME_AND_PASSWORD),
        Item.structure(
            Tag.CREDENTIAL_VALUE,
            Item.text(Tag.USERNAME, "alice"),
            Item.text(Tag.PASSWORD, "a password"),
        ),
    )
    request = Item.structure(Tag.REQUEST_MESSAGE, credential)
    monkeypatch.setattr(Item, "encode", encode)
    with keeping() as keep:
        parameters(gcm(), keep)
        assert Item.decode(bytes(keep[0])) == gcm()

    wiped: list[bytes] = []

    def wipe(array: Any) -> None:
        held = b"a password" in bytes(array)
        _owned.wipe(array)
        if held:
            wiped.append(bytes(array))

    monkeypatch.setattr("kmipkit_agility.guard.wipe", wipe)
    monkeypatch.setattr("kmipkit._convert.wipe", wipe)
    with (
        Policy.from_yaml("format: 1\nname: orders\n") as policy,
        Guard(policy, Mode.ENFORCE) as guard,
        pytest.raises(AgilityError),
    ):
        guard.decide(request)
    Source.central(Options(host="localhost", credentials=[credential])).close()
    assert len(wiped) == 2
    assert not any(map(any, wiped))
