"""The policy changes, and the program follows it: a key of 128 bits is
replaced by one of 256, what it encrypted is encrypted again, and a document
gets two signatures, of two algorithms. It destroys at the end only the keys
it made. The server is named as for every example (_common.py).

    python policy_migrate.py
"""

from __future__ import annotations

import sys
from dataclasses import replace

from _common import options, retire, unique_name
from kmipkit import Client, CryptographicParameters, Id
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    HashingAlgorithm,
    MaskGenerator,
    PaddingMethod,
)

from kmipkit_agility import (
    NOT_VERIFIED,
    PLAINTEXT_NEEDED,
    AgilityError,
    Encrypted,
    Guard,
    Mode,
    Policy,
    SignatureCheck,
    SignWith,
)

ARCHIVE = """\
format: 1
name: archive
recipes:
  archive-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 128
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  archive-rsa:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  archive-ed25519:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
"""


def make(client: Client, guard: Guard, recipe: str, name: str, mine: list[str | Id]) -> str | Id:
    """An Active key, or a pair, by recipe. `mine` receives each key made, for
    `main` to destroy."""
    made = guard.create_key(client, recipe, name)
    keys = [key for key in (made.unique_identifier, made.public_key) if key]
    mine.extend(keys)
    for key in keys:
        client.activate(key)
    return made.unique_identifier


def data(client: Client, guard: Guard, name: str, mine: list[str | Id]) -> None:
    old = make(client, guard, "archive-dek", name, mine)
    letter, shelf = b"letter 1: dear all", b"shelf 7"
    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        cryptographic_algorithm=CryptographicAlgorithm.AES,
    ).to_item()
    # To encrypt, the server makes the IV, and returns it.
    gcm_random_iv = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        cryptographic_algorithm=CryptographicAlgorithm.AES,
        random_iv=True,
    ).to_item()
    answer = client.encrypt(
        old,
        letter,
        cryptographic_parameters=gcm_random_iv,
        authenticated_encryption_additional_data=shelf,
    )
    # What the program keeps: all that Decrypt needs.
    kept = Encrypted.of(
        answer, authenticated_encryption_additional_data=shelf, cryptographic_parameters=gcm
    )

    # The policy asks for 256 bits from now on.
    with Policy.from_yaml(ARCHIVE.replace("Length: 128", "Length: 256")) as after:
        guard.set_policy(after)
    # [migrate]
    migrated = guard.migrate(client, "archive-dek", name)
    if migrated is not None:
        mine.append(migrated.created.unique_identifier)
        # The new key was made all the same: with a problem that the name did
        # not move, migrate again goes on with it. !r escapes the server's text.
        print(f"migrated, with {len(migrated.problems)} problems")
        for problem in migrated.problems:
            print(f"problem: {problem.kind.value}: {problem.message!r}")
    again = guard.migrate(client, "archive-dek", name)
    print(f"there is nothing more to migrate: {again is None}")
    # [/migrate]

    # [reencrypt]
    # First without the plaintext leaving the server; if it cannot, this
    # program accepts that it comes and goes back.
    try:
        moved = guard.reencrypt(
            client, "archive-dek", name, kept, cryptographic_parameters=gcm_random_iv
        )
    except AgilityError as why:
        if why.status != PLAINTEXT_NEEDED:
            raise
        print("the server needs the plaintext to come to the program")
        moved = guard.reencrypt(
            client,
            "archive-dek",
            name,
            kept,
            cryptographic_parameters=gcm_random_iv,
            through_the_client=True,
        )
    if moved is not None:
        # Here a program stores all of `moved`, and only then drops `kept`.
        read = client.decrypt(
            Id.reference(moved.unique_identifier) if moved.reference else moved.unique_identifier,
            moved.data,
            cryptographic_parameters=gcm,
            iv_counter_nonce=moved.iv_counter_nonce,
            authenticated_encryption_tag=moved.authenticated_encryption_tag,
            authenticated_encryption_additional_data=moved.authenticated_encryption_additional_data,
        )
        print(f"the letter is read with the new key: {read.data == letter}")
    # [/reencrypt]


def shown(checks: tuple[SignatureCheck, SignatureCheck]) -> str:
    return ", ".join(check.state.name.lower() for check in checks)


def signatures(client: Client, guard: Guard, rsa: str, ed25519: str) -> None:
    # [sign]
    contract = b"contract 1"
    # An RSA key has to be told how it signs; Ed25519 has one way.
    pss = CryptographicParameters(
        cryptographic_algorithm=CryptographicAlgorithm.RSA,
        padding_method=PaddingMethod.PSS,
        hashing_algorithm=HashingAlgorithm.SHA_256,
        salt_length=32,  # that of the digest
        mask_generator=MaskGenerator.MGF1,
        mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
    ).to_item()
    keys = (SignWith("archive-rsa", rsa, pss), SignWith("archive-ed25519", ed25519))
    signed = guard.sign_dual(client, keys, contract)
    # It returns only if both are good.
    checks = guard.verify_dual(client, contract, signed)
    print(f"the two signatures: {shown(checks)}")
    # [/sign]

    # [altered]
    # One that is not right is enough to refuse both, by default.
    wrong = bytes([signed[0].signature[0] ^ 1]) + signed[0].signature[1:]
    altered = (replace(signed[0], signature=wrong), signed[1])
    try:
        guard.verify_dual(client, contract, altered)
    except AgilityError as why:
        if why.status != NOT_VERIFIED or why.checks is None:
            raise
        print(f"with one altered, refused: {shown(why.checks)}")
    checks = guard.verify_dual(client, contract, altered, one_is_enough=True)
    print(f"if one is enough: {shown(checks)}")
    # [/altered]


def main() -> int:
    mine: list[str | Id] = []
    with (
        Policy.from_yaml(ARCHIVE) as policy,
        Guard(policy, Mode.ENFORCE) as guard,
        Client(options(guard.hook)) as client,
    ):
        try:
            data(client, guard, unique_name("archive"), mine)
            rsa, ed25519 = unique_name("rsa"), unique_name("ed25519")
            make(client, guard, "archive-rsa", rsa, mine)
            make(client, guard, "archive-ed25519", ed25519, mine)
            signatures(client, guard, rsa, ed25519)
        finally:
            for key in mine:
                retire(client, key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
