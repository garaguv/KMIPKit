"""The package of crypto-agility, `kmipkit_agility`, against the server: the
keys its recipes make, the requests its rules refuse, fill in or report, and
what it does over time (rotation, migration, encrypting again, two
signatures). `agility.py` measures what the server does by itself; here the
package does the work, and a check that does not pass says what a program
with policies cannot do on this server.

The central server is not here: it needs a certificate of a server, which a
verification is not given (verifications/cosmian/agility-examples.sh runs it).

The counterpart of verifications/rust/src/checks/policies.rs: the same
checks, in the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any, TypeVar

from kmipkit import Attributes, Client, Item, KmipError, Refused
from kmipkit.constants import (
    CryptographicAlgorithm,
    HashingAlgorithm,
    ObjectType,
    PaddingMethod,
    Tag,
)
from kmipkit.operations import CreateRequest, DecryptRequest, EncryptRequest
from kmipkit_agility import (
    NOT_VERIFIED,
    PUBLIC_SUFFIX,
    TAG_NAMESPACE,
    AgilityError,
    Capability,
    ChangeKind,
    Created,
    Encrypted,
    Finding,
    FindingKind,
    Guard,
    InventoryKey,
    MadeUnder,
    Mode,
    Policy,
    Renewed,
    Rotated,
    RotationProblemKind,
    Rules,
    SignatureState,
    SignWith,
    Source,
    Store,
    certificates,
    renew_certificate,
)

from .. import kit, local
from ..catalogue import Area
from ..harness import Session, is_transport_failure
from ..kit import CIPHER_USAGE
from .operations import (
    create_aes,
    gcm_random_iv,
    ids_line,
    issued,
    locate,
    named,
    only_id,
    x509_object,
)

# The plaintext the checks encrypt and sign.
PLAINTEXT = b"kmipkit crypto-agility"

CONTACT = "kmipkit-interop@example.com"

_T = TypeVar("_T")


def _policy_text(length: int) -> str:
    """The policy of the checks, with the length of its data keys. Its rules
    are of *Create* only, so that what a check cleans up is never refused."""
    return f"""format: 1
name: interop
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: {length}
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 2048}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  signing-long:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
rules:
  - rule: length
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {{at_least: {length}}}
  - rule: contact
    operations: [Create]
    field: Contact Information
    fill: {CONTACT}
"""


class _Stop(Exception):
    """The check ends here: its failure is recorded in the session."""


def _need(value: _T | None) -> _T:
    """What a step of `kit` gave; the check ends if it failed."""
    if value is None:
        raise _Stop
    return value


def _ensure(s: Session, condition: bool, what: str) -> None:
    if not s.ensure(condition, what):
        raise _Stop


def _wrong(s: Session, what: str) -> _Stop:
    s.fail_wrong(what)
    return _Stop()


def _step(s: Session, step: str, call: Callable[[Client], _T]) -> _T:
    """What a step of the package gave. What it says by itself, and is no
    failure of a request, is a wrong result."""
    try:
        return call(_need(s.client()))
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        s.fail_step(step, error)
    except AgilityError as error:
        s.fail_wrong(f"{step}: {error}")
    raise _Stop


def _guarded(s: Session, guard: Guard, body: Callable[[], None]) -> bool:
    """Runs `body` with every request of the connection under `guard`. The
    connection is dropped afterwards, so that no other check has the guard."""
    try:
        _need(s.client()).set_request_hook(guard.hook)
        body()
    except _Stop:
        return False
    except AgilityError as error:
        return s.fail_wrong(str(error))
    finally:
        s.reconnect()
    return True


def _under_policy(
    s: Session, length: int, body: Callable[[Session, Guard], None], mode: Mode = Mode.ENFORCE
) -> bool:
    """The same, under a guard of its own with the policy."""
    try:
        with Policy.from_yaml(_policy_text(length)) as policy, Guard(policy, mode) as guard:
            return _guarded(s, guard, lambda: body(s, guard))
    except AgilityError as error:
        return s.fail_wrong(f"the policy cannot be read: {error}")


def _make(s: Session, guard: Guard, recipe: str, name: str) -> Created:
    """A key made by a recipe."""
    made = _step(s, "Create by recipe", lambda c: guard.create_key(c, recipe, name))
    s.track(made.unique_identifier)
    s.track(made.public_key)
    return made


def _make_active(s: Session, guard: Guard, recipe: str, name: str) -> Created:
    """The same, *Active*."""
    made = _make(s, guard, recipe, name)
    for key in (made.unique_identifier, made.public_key):
        if key is not None and not kit.activate(s, key):
            raise _Stop
    return made


def _expect_name(s: Session, guard: Guard, name: str, key: str) -> None:
    found = _step(s, "the key by its name", lambda c: guard.key(c, name))
    _ensure(s, found == key, f"{name} leads to {found}, not {key}")


def _replaced(s: Session, guard: Guard, name: str, done: Rotated) -> str:
    """What a rotation or a migration made, with nothing left to look at."""
    new = done.created.unique_identifier
    s.track(new)
    s.track(done.created.public_key)
    for problem in done.problems:
        s.note(f"{problem.kind.value}: {problem.message}")
    kinds = ", ".join(problem.kind.value for problem in done.problems)
    _ensure(s, not done.problems, f"the new key was made, with problems: {kinds}")
    _expect_name(s, guard, name, new)
    return new


def _expect_length(s: Session, key: str, length: int) -> None:
    read = kit.attribute(s, key, Tag.CRYPTOGRAPHIC_LENGTH)
    if isinstance(read, kit.Failed):
        raise _Stop
    _ensure(
        s,
        read is not None and read.get_integer() == length,
        f"the key has {kit.item_line(read)}, not {length}",
    )


def _encrypt(s: Session, key: str) -> Encrypted:
    request = EncryptRequest(
        unique_identifier=key, data=PLAINTEXT, cryptographic_parameters=gcm_random_iv()
    )
    answer = _need(s.go("Encrypt", request))
    try:
        return Encrypted.of(answer, cryptographic_parameters=gcm_random_iv())
    except ValueError as error:
        raise _wrong(s, f"Encrypt: {error}") from None


def _expect_decrypts(s: Session, encrypted: Encrypted) -> None:
    request = DecryptRequest(
        unique_identifier=encrypted.unique_identifier,
        data=encrypted.data,
        cryptographic_parameters=gcm_random_iv(),
        iv_counter_nonce=encrypted.iv_counter_nonce,
        authenticated_encryption_tag=encrypted.authenticated_encryption_tag,
    )
    answer = _need(s.go("Decrypt", request))
    _ensure(s, answer.data == PLAINTEXT, "Decrypt gave something else than what was encrypted")


# ---- Recipes ------------------------------------------------------------------


def _key_by_recipe(s: Session, guard: Guard) -> None:
    name = s.new_name()
    key = _make(s, guard, "dek", name).unique_identifier
    read = _need(kit.attributes(s, key, [Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH]))
    for expected in (
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    ):
        _ensure(
            s, kit.items_contain(read, expected), f"the key does not have {kit.item_line(expected)}"
        )
    found = _need(locate(s, named(name)))
    _ensure(
        s, only_id(found.unique_identifiers, key), "Locate by its Name does not give the key alone"
    )


def _pair_by_recipe(s: Session, guard: Guard) -> None:
    name = s.new_name()
    made = _make_active(s, guard, "signing", name)
    if made.public_key is None:
        raise _wrong(s, "no public key was given")
    _expect_name(s, guard, name, made.unique_identifier)
    _expect_name(s, guard, name + PUBLIC_SUFFIX, made.public_key)


def _whether_it_can(s: Session, guard: Guard) -> None:
    with guard.policies()[0] as policy:
        report = _step(s, "Query", policy.check)
    for recipe in report.recipes:
        s.note(f"{recipe.recipe}: {recipe.can.value} ({recipe.why})")
        try:
            _make(s, guard, recipe.recipe, s.new_name())
            made = True
        except _Stop:
            if not s.was_refused():
                raise
            s.forgive()
            made = False
        _ensure(
            s,
            recipe.can is Capability.UNKNOWN or (recipe.can is Capability.YES) == made,
            f"the check says {recipe.can.value} of {recipe.recipe}, and the server "
            f"{'made' if made else 'did not make'} it",
        )


# ---- Rules --------------------------------------------------------------------


def _refused_before_sent(s: Session, guard: Guard) -> None:
    del guard
    name = s.new_name()
    attributes = named(name)
    attributes.add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    attributes.add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)
    attributes.add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    request = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)

    def create(client: Client) -> str | None:
        try:
            made = client.send(request)
        except Refused as refusal:
            return str(refusal)
        s.track(made.unique_identifier)
        return None

    reason = _step(s, "Create", create)
    if reason is None:
        raise _wrong(s, "the AES-128 key was made")
    _ensure(s, "length" in reason, f"the refusal does not name the rule: {reason}")
    found = _need(locate(s, named(name)))
    _ensure(s, not found.unique_identifiers, "the server has the refused key")


def _contact(s: Session) -> Item | None:
    """The *Contact Information* of a new AES-256 key."""
    key = _need(kit.create_aes(s, 256, CIPHER_USAGE))
    read = kit.attribute(s, key, Tag.CONTACT_INFORMATION)
    if isinstance(read, kit.Failed):
        raise _Stop
    return read


def _filled_in(s: Session, guard: Guard) -> None:
    del guard
    read = _contact(s)
    _ensure(s, kit.item_text(read) == CONTACT, f"the key has {kit.item_line(read)}")


def _warned(s: Session, guard: Guard) -> None:
    seen: list[Finding] = []
    guard.on_finding(seen.append)
    read = _contact(s)
    _ensure(s, read is None, f"the key has {kit.item_line(read)}")
    _ensure(
        s,
        any(found.kind == FindingKind.FILLED and not found.enforced for found in seen),
        f"the rule was not reported: {seen}",
    )


# ---- What the keys say --------------------------------------------------------


def _mark(s: Session, guard: Guard) -> None:
    key = _make(s, guard, "dek", s.new_name()).unique_identifier
    read = _need(kit.attributes(s, key, [Tag.APPLICATION_SPECIFIC_INFORMATION]))
    marks = (
        kit.child_text(item, Tag.APPLICATION_DATA)
        for item in read
        if kit.child_text(item, Tag.APPLICATION_NAMESPACE) == TAG_NAMESPACE
    )
    mark = next(marks, None)
    if mark is None:
        raise _wrong(s, "the key has no mark")
    _ensure(s, '"recipe":"dek"' in mark, f"the mark does not name the recipe: {mark}")
    information = Item.structure(
        Tag.APPLICATION_SPECIFIC_INFORMATION,
        Item.text(Tag.APPLICATION_NAMESPACE, TAG_NAMESPACE),
        Item.text(Tag.APPLICATION_DATA, mark),
    )
    found = _need(locate(s, Attributes().add_item(information)))
    _ensure(
        s,
        key in map(str, found.unique_identifiers or ()),
        f"Locate by the mark does not find the key: {ids_line(found.unique_identifiers)}",
    )


def _inventory(s: Session, argument: Any) -> bool:
    old = create_aes(s, 128, None, None)
    if old is None:
        return False

    def body(s: Session, guard: Guard) -> None:
        new = _make(s, guard, "dek", s.new_name()).unique_identifier
        inventory = _step(s, "the inventory", guard.inventory)
        _ensure(s, inventory.complete, "the inventory is not complete")

        def of(identifier: str) -> InventoryKey:
            for key in inventory.keys:
                if key.unique_identifier == identifier:
                    return key
            raise _wrong(s, f"{identifier} is not in the inventory")

        made, unmarked = of(new), of(old)
        _ensure(
            s,
            made.made_under is MadeUnder.IN_FORCE and made.today.rules is Rules.ALLOWED,
            f"the new key: {made.made_under.value}, {made.today}",
        )
        _ensure(
            s,
            unmarked.made_under is MadeUnder.UNMARKED
            and unmarked.today.rules is Rules.REFUSED
            and unmarked.today.rule == "length",
            f"the AES-128 key: {unmarked.made_under.value}, {unmarked.today}",
        )
        _ensure(
            s,
            made.quantum_safe is True and unmarked.quantum_safe is True,
            f"quantum safe: AES-256 {made.quantum_safe}, AES-128 {unmarked.quantum_safe}",
        )
        csv, cbom = inventory.csv(), inventory.cbom()
        _ensure(
            s,
            len(csv.split("\r\n")) == len(inventory.keys) + 2 and f"{new},Symmetric Key," in csv,
            "the CSV has not a row for each key",
        )
        _ensure(
            s,
            '"specVersion": "1.6"' in cbom and f'"bom-ref": "key:{new}"' in cbom,
            "the CBOM has not the key",
        )

    return _under_policy(s, 256, body)


# ---- A new version ------------------------------------------------------------


def _from_folder(s: Session, argument: Any) -> bool:
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "interop.yaml")
        file.write_text(_policy_text(128), encoding="utf-8")
        try:
            # Without `every` it is read again when the check says.
            with Store(Source.folder(folder)) as store, store.guard() as guard:

                def body() -> None:
                    for length in (128, 256):
                        if length == 256:
                            file.write_text(_policy_text(256), encoding="utf-8")
                            changes = store.refresh()
                            _ensure(
                                s,
                                any(change.kind == ChangeKind.APPLIED for change in changes),
                                f"the new version was not applied: {changes}",
                            )
                        key = _make(s, guard, "dek", s.new_name()).unique_identifier
                        _expect_length(s, key, length)

                return _guarded(s, guard, body)
        except AgilityError as error:
            return s.fail_wrong(f"the store: {error}")


# ---- Rotation, migration, encrypting again --------------------------------------


def _rotated(s: Session, guard: Guard) -> None:
    name = s.new_name()
    old = _make_active(s, guard, "dek", name).unique_identifier
    before = _encrypt(s, old)
    rotated = _step(s, "Re-key by policy", lambda c: guard.rotate(c, "dek", name))
    new = _replaced(s, guard, name, rotated)
    _expect_decrypts(s, before)
    _expect_decrypts(s, _encrypt(s, new))


def _pair_rotated(s: Session, guard: Guard) -> None:
    name = s.new_name()
    _make_active(s, guard, "signing", name)
    rotated = _step(s, "Re-key Key Pair by policy", lambda c: guard.rotate(c, "signing", name))
    _replaced(s, guard, name, rotated)


def _not_due(s: Session, guard: Guard) -> None:
    name = s.new_name()
    _make_active(s, guard, "dek", name)
    due = _step(s, "Re-key if due", lambda c: guard.rotate_if_due(c, "dek", name))
    if due is not None:
        s.track(due.created.unique_identifier)
        raise _wrong(s, "a key just made was rotated")


def _migrated(s: Session, guard: Guard) -> None:
    name = s.new_name()
    old = _make_active(s, guard, "dek", name).unique_identifier
    before = _encrypt(s, old)
    with Policy.from_yaml(_policy_text(256)) as policy:
        guard.set_policy(policy)
    migrated = _step(s, "the migration", lambda c: guard.migrate(c, "dek", name))
    if migrated is None:
        raise _wrong(s, "the AES-128 key was not migrated")
    new = _replaced(s, guard, name, migrated)
    _expect_length(s, new, 256)
    _expect_decrypts(s, before)
    again = _step(s, "the migration, again", lambda c: guard.migrate(c, "dek", name))
    if again is not None:
        s.track(again.created.unique_identifier)
        raise _wrong(s, "it was migrated twice")


def _encrypted_again(through_the_client: bool) -> Callable[[Session, Guard], None]:
    def body(s: Session, guard: Guard) -> None:
        name = s.new_name()
        old = _make_active(s, guard, "dek", name).unique_identifier
        before = _encrypt(s, old)
        rotated = _step(s, "Re-key by policy", lambda c: guard.rotate(c, "dek", name))
        new = rotated.created.unique_identifier
        s.track(new)
        moved = _step(
            s,
            "encrypting again",
            lambda c: guard.reencrypt(
                c,
                "dek",
                name,
                before,
                cryptographic_parameters=gcm_random_iv(),
                through_the_client=through_the_client,
            ),
        )
        if moved is None:
            raise _wrong(s, "the data was taken for encrypted already")
        _ensure(
            s, moved.unique_identifier == new, f"it is under {moved.unique_identifier}, not {new}"
        )
        _expect_decrypts(s, moved)

    return body


# ---- Two signatures -----------------------------------------------------------


def _two_signatures(s: Session, guard: Guard) -> None:
    parameters = kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PSS, HashingAlgorithm.SHA_256)
    short, long = s.new_name(), s.new_name()
    _make_active(s, guard, "signing", short)
    _make_active(s, guard, "signing-long", long)
    keys = (SignWith("signing", short, parameters), SignWith("signing-long", long, parameters))
    signed = _step(s, "two signatures", lambda c: guard.sign_dual(c, keys, PLAINTEXT))
    _step(s, "verifying the two", lambda c: guard.verify_dual(c, PLAINTEXT, signed))

    first = signed[0].signature
    altered = (replace(signed[0], signature=bytes([first[0] ^ 1]) + first[1:]), signed[1])

    def verify_altered(client: Client) -> bool:
        try:
            guard.verify_dual(client, PLAINTEXT, altered)
        except AgilityError as error:
            if error.status != NOT_VERIFIED:
                raise
            return False
        return True

    if _step(s, "verifying one altered", verify_altered):
        raise _wrong(s, "an altered signature was taken for valid")
    checks = _step(
        s,
        "verifying one altered, if one is enough",
        lambda c: guard.verify_dual(c, PLAINTEXT, altered, one_is_enough=True),
    )
    _ensure(
        s,
        checks[0].state is not SignatureState.VALID and checks[1].state is SignatureState.VALID,
        f"the checks are {checks}",
    )


def _certificate_ends_soon(s: Session, argument: Any) -> bool:
    """The certificates that end soon (docs/certificates.md): no policy is needed."""
    der = local.ok(s, local.certificate(local.rsa_key(), s.new_name()))
    if der is None:
        return False
    identifier = kit.register(s, x509_object(der))
    if identifier is None:
        return False
    try:
        listed = _step(s, "the certificates", lambda c: certificates(c, timedelta(days=60)))
    except _Stop:
        return False
    if not s.ensure(listed.complete, "the list is not complete"):
        return False
    one = next((one for one in listed.certificates if one.unique_identifier == identifier), None)
    if one is None:
        return s.fail_wrong(f"{identifier} is not in the list")
    return s.ensure(
        one.expiring is True and one.not_after is not None,
        f"whether it ends soon: {one.expiring}, its date: {one.not_after}, {one.error}",
    )


def _renew(s: Session, old: str, common_name: str) -> Renewed:
    """The renewal, and if the server refuses it, again with a PKCS#10 request made here."""
    try:
        return _step(s, "the renewal", lambda c: renew_certificate(c, old))
    except _Stop:
        if not s.was_refused():
            raise
    refusal = s.set_aside()
    request = _need(local.ok(s, local.certificate_request(local.rsa_key(), common_name)))
    try:
        renewed = _step(
            s,
            "the renewal with a certificate request",
            lambda c: renew_certificate(c, old, certificate_request=request),
        )
    except _Stop:
        s.forgive()
        s.put_back(refusal)
        raise
    s.note("the server renews the certificate with its request sent again")
    return renewed


def _certificate_issued_again(s: Session, argument: Any) -> bool:
    common_name = s.new_name()
    old = issued(s, common_name)
    if old is None:
        return False
    # Whether the server activates certificates or not does not matter.
    if not kit.activate(s, old):
        s.forgive()
    try:
        renewed = _renew(s, old, common_name)
    except _Stop:
        return False
    new = renewed.created.unique_identifier
    s.track(new)
    for problem in renewed.problems:
        s.note(f"{problem.kind.value}: {problem.message}")
    # Issued one after the other, the two can end at the same time.
    kinds = [p.kind.value for p in renewed.problems if p.kind is not RotationProblemKind.DATES]
    by = renewed.replaced.replaced_by
    return s.ensure(
        not kinds, f"the new certificate was made, with problems: {', '.join(kinds)}"
    ) and s.ensure(new != old and by == new, f"{old} is replaced by {by}, and the new one is {new}")


def run(s: Session) -> None:
    def check(
        area: Area,
        row: str,
        variant: str,
        sent: str,
        body: Callable[[Session, Guard], None],
        length: int = 256,
        mode: Mode = Mode.ENFORCE,
    ) -> None:
        s.check(area, row, variant, sent, lambda s, _: _under_policy(s, length, body, mode))

    check(
        Area.POLICIES,
        "Policy: a key by recipe",
        "AES-256, named by the program",
        "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic "
        "Length); Locate (Name)",
        _key_by_recipe,
    )
    check(
        Area.POLICIES,
        "Policy: a key pair by recipe",
        "RSA-2048, each key with its Name",
        "Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
        _pair_by_recipe,
    )
    check(
        Area.POLICIES,
        "Policy: whether the server can make its keys",
        "what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)",
        _whether_it_can,
    )
    check(
        Area.POLICIES,
        "Policy: what a rule refuses is not sent",
        "an AES-128 key, where the policy asks for 256 bits",
        "Create (AES-128, refused before it is sent); Locate (Name)",
        _refused_before_sent,
    )
    check(
        Area.POLICIES,
        "Policy: a field a rule fills in",
        "Contact Information",
        "Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
        _filled_in,
    )
    check(
        Area.POLICIES,
        "Policy: warn mode sends and reports",
        "a field it would fill in",
        "Create (AES-256, sent as it is); Get Attributes (Contact Information)",
        _warned,
        mode=Mode.WARN,
    )
    check(
        Area.POLICIES,
        "Policy: the mark of the policies in a key",
        "Application Specific Information",
        "Create (as the recipe says, marked); Get Attributes (Application Specific "
        "Information); Locate (by it)",
        _mark,
    )
    s.check(
        Area.INVENTORY,
        "Policy: the inventory",
        "a key made under the policy, and one the policy would refuse today; whether each "
        "resists a quantum computer; the inventory as CSV and as a CBOM",
        "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get "
        "Attributes of every key",
        _inventory,
    )
    s.check(
        Area.STORE,
        "Policy: a new version while the program runs",
        "from a folder",
        "Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: "
        "AES-256); Get Attributes (Cryptographic Length)",
        _from_folder,
    )
    check(
        Area.ROTATE,
        "Policy: a key rotated by its name",
        "AES-256, with what the old key encrypted",
        "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt "
        "with the old key; Encrypt and Decrypt with the new one",
        _rotated,
    )
    check(
        Area.ROTATE,
        "Policy: a key pair rotated by its name",
        "RSA-2048",
        "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
        _pair_rotated,
    )
    check(
        Area.ROTATE,
        "Policy: a key that is not due is not rotated",
        "just made, with rotate_every 90 days",
        "Create (as the recipe says); Activate; Get Attributes (its dates)",
        _not_due,
    )
    check(
        Area.MIGRATE,
        "Policy: a key migrated to what the recipe says now",
        "AES-128 to AES-256, with what the old key encrypted",
        "Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create "
        "(AES-256); the links, the Name and Activate; the key by its name; Decrypt with the old "
        "key",
        _migrated,
        length=128,
    )
    for row, variant, through_the_client in (
        (
            "Policy: data encrypted again inside the server",
            "in one batch, without giving the plaintext",
            False,
        ),
        (
            "Policy: data encrypted again through the program",
            "the plaintext comes and goes back",
            True,
        ),
    ):
        check(
            Area.MIGRATE,
            row,
            variant,
            "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key "
            "and Encrypt with the new one; Decrypt",
            _encrypted_again(through_the_client),
        )
    check(
        Area.MIGRATE,
        "Policy: two signatures of a document",
        "RSA-2048 and RSA-3072, PSS with SHA-256",
        "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of "
        "both; the same with one altered",
        _two_signatures,
    )
    s.check(
        Area.CERTIFICATES,
        "Certificates: the one that ends soon",
        "of 30 days, asked for those that end within 60",
        "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of "
        "every certificate",
        _certificate_ends_soon,
    )
    s.check(
        Area.CERTIFICATES,
        "Certificates: one issued again",
        "a certificate the server issued",
        "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the "
        "server refuses without one; Get and Get Attributes of both; their links",
        _certificate_issued_again,
    )
