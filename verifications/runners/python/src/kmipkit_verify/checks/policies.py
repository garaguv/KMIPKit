"""The package of crypto-agility, `kmipkit_agility`, against the server: the
keys its recipes make, the requests its rules refuse, fill in or report, and
what it does over time (rotation, migration, encrypting again, two
signatures). `agility.py` measures what the server does by itself; here the
package does the work, and a check that does not pass says what a program
with policies cannot do on this server.

Where policies are kept, and the central server, are in `policy_places.py`.

The counterpart of verifications/runners/rust/src/checks/policies.rs: the same
checks, in the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import asyncio
import tempfile
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any, TypeVar

from kmipkit import AsyncPool, Attributes, Client, Item, KmipError, Refused
from kmipkit.constants import (
    CertificateRequestType,
    CryptographicAlgorithm,
    HashingAlgorithm,
    LinkType,
    ObjectType,
    PaddingMethod,
    Tag,
    Version,
)
from kmipkit.operations import (
    CreateKeyPairRequest,
    CreateRequest,
    DecryptRequest,
    EncryptRequest,
)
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
    Recipe,
    Renewed,
    Rotated,
    RotationProblemKind,
    Rules,
    SignatureState,
    SignWith,
    Source,
    Store,
    certificates,
    inventory,
    renew_certificate,
)

from .. import kit, local
from ..catalogue import Area
from ..harness import Body, Session, is_transport_failure
from ..kit import CIPHER_USAGE
from ..options import option
from .envelope import Stop, ensure, need
from .operations import (
    certify,
    create_aes,
    gcm_random_iv,
    get_certificate,
    ids_line,
    issued,
    locate,
    named,
    only_id,
    signed_by,
    x509_object,
)
from .versions import since

# The plaintext the checks encrypt and sign.
PLAINTEXT = b"kmipkit crypto-agility"

CONTACT = "kmipkit-interop@example.com"

_T = TypeVar("_T")


def policy_text(length: int) -> str:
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


def wrong(s: Session, what: str) -> Stop:
    s.fail_wrong(what)
    return Stop()


def step(s: Session, step: str, call: Callable[[Client], _T]) -> _T:
    """What a step of the package gave. What it says by itself, and is no
    failure of a request, is a wrong result."""
    try:
        return call(need(s.client()))
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        s.fail_step(step, error)
    except AgilityError as error:
        s.fail_wrong(f"{step}: {error}")
    raise Stop


def guarded(s: Session, guard: Guard, body: Callable[[], None]) -> bool:
    """Runs `body` with every request of the connection under `guard`. The
    connection is dropped afterwards, so that no other check has the guard."""
    try:
        need(s.client()).set_request_hook(guard.hook)
        body()
    except Stop:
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
        with Policy.from_yaml(policy_text(length)) as policy, Guard(policy, mode) as guard:
            return guarded(s, guard, lambda: body(s, guard))
    except AgilityError as error:
        return s.fail_wrong(f"the policy cannot be read: {error}")


def make(s: Session, guard: Guard, recipe: str, name: str) -> Created:
    """A key made by a recipe."""
    made = step(s, "Create by recipe", lambda c: guard.create_key(c, recipe, name))
    s.track(made.unique_identifier)
    s.track(made.public_key)
    return made


def _make_active(s: Session, guard: Guard, recipe: str, name: str) -> Created:
    """The same, *Active*."""
    made = make(s, guard, recipe, name)
    for key in (made.unique_identifier, made.public_key):
        if key is not None and not kit.activate(s, str(key)):
            raise Stop
    return made


def _expect_name(s: Session, guard: Guard, name: str, key: str) -> None:
    found = str(step(s, "the key by its name", lambda c: guard.key(c, name)))
    ensure(s, found == key, f"{name} leads to {found}, not {key}")


def _replaced(s: Session, guard: Guard, name: str, done: Rotated) -> str:
    """What a rotation or a migration made, with nothing left to look at."""
    new = str(done.created.unique_identifier)
    s.track(new)
    s.track(done.created.public_key)
    for problem in done.problems:
        s.note(f"{problem.kind.value}: {problem.message}")
    kinds = ", ".join(problem.kind.value for problem in done.problems)
    ensure(s, not done.problems, f"the new key was made, with problems: {kinds}")
    _expect_name(s, guard, name, new)
    return new


def _expect_length(s: Session, key: str, length: int) -> None:
    read = kit.attribute(s, key, Tag.CRYPTOGRAPHIC_LENGTH)
    if isinstance(read, kit.Failed):
        raise Stop
    ensure(
        s,
        read is not None and read.get_integer() == length,
        f"the key has {kit.item_line(read)}, not {length}",
    )


def _encrypt(s: Session, key: str) -> Encrypted:
    request = EncryptRequest(
        unique_identifier=key, data=PLAINTEXT, cryptographic_parameters=gcm_random_iv()
    )
    answer = need(s.go("Encrypt", request))
    try:
        return Encrypted.of(answer, cryptographic_parameters=gcm_random_iv())
    except ValueError as error:
        raise wrong(s, f"Encrypt: {error}") from None


def _expect_decrypts(s: Session, encrypted: Encrypted) -> None:
    request = DecryptRequest(
        unique_identifier=encrypted.unique_identifier,
        data=encrypted.data,
        cryptographic_parameters=gcm_random_iv(),
        iv_counter_nonce=encrypted.iv_counter_nonce,
        authenticated_encryption_tag=encrypted.authenticated_encryption_tag,
    )
    answer = need(s.go("Decrypt", request))
    ensure(s, answer.data == PLAINTEXT, "Decrypt gave something else than what was encrypted")


# ---- Recipes ------------------------------------------------------------------


def _key_by_recipe(s: Session, guard: Guard) -> None:
    name = s.new_name()
    key = str(make(s, guard, "dek", name).unique_identifier)
    read = need(kit.attributes(s, key, [Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH]))
    for expected in (
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    ):
        ensure(
            s, kit.items_contain(read, expected), f"the key does not have {kit.item_line(expected)}"
        )
    found = need(locate(s, named(name)))
    ensure(
        s, only_id(found.unique_identifiers, key), "Locate by its Name does not give the key alone"
    )


def _pair_by_recipe(s: Session, guard: Guard) -> None:
    name = s.new_name()
    made = _make_active(s, guard, "signing", name)
    if made.public_key is None:
        raise wrong(s, "no public key was given")
    _expect_name(s, guard, name, str(made.unique_identifier))
    _expect_name(s, guard, name + PUBLIC_SUFFIX, str(made.public_key))


def _whether_it_can(s: Session, guard: Guard) -> None:
    for policy in guard.policies():
        with policy:
            _foreseen(s, guard, policy)


def _foreseen(s: Session, guard: Guard, policy: Policy) -> None:
    """Whether the server makes the keys of `policy` that its check says."""
    report = step(s, "Query", policy.check)
    for recipe in report.recipes:
        s.note(f"{recipe.recipe}: {recipe.can.value} ({recipe.why})")
        try:
            make(s, guard, recipe.recipe, s.new_name())
            made = True
        except Stop:
            if not s.was_refused() and not s.was_not_in_version():
                raise
            s.forgive()
            made = False
        ensure(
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

    reason = step(s, "Create", create)
    if reason is None:
        raise wrong(s, "the AES-128 key was made")
    ensure(s, "length" in reason, f"the refusal does not name the rule: {reason}")
    found = need(locate(s, named(name)))
    ensure(s, not found.unique_identifiers, "the server has the refused key")


def _contact(s: Session) -> Item | None:
    """The *Contact Information* of a new AES-256 key."""
    key = need(kit.create_aes(s, 256, CIPHER_USAGE))
    read = kit.attribute(s, key, Tag.CONTACT_INFORMATION)
    if isinstance(read, kit.Failed):
        raise Stop
    return read


def _filled_in(s: Session, guard: Guard) -> None:
    del guard
    read = _contact(s)
    ensure(s, kit.item_text(read) == CONTACT, f"the key has {kit.item_line(read)}")


def _warned(s: Session, guard: Guard) -> None:
    seen: list[Finding] = []
    guard.on_finding(seen.append)
    read = _contact(s)
    ensure(s, read is None, f"the key has {kit.item_line(read)}")
    ensure(
        s,
        any(found.kind == FindingKind.FILLED and not found.enforced for found in seen),
        f"the rule was not reported: {seen}",
    )


# ---- What the keys say --------------------------------------------------------


def _mark(s: Session, guard: Guard) -> None:
    key = str(make(s, guard, "dek", s.new_name()).unique_identifier)
    read = need(kit.attributes(s, key, [Tag.APPLICATION_SPECIFIC_INFORMATION]))
    marks = (
        kit.child_text(item, Tag.APPLICATION_DATA)
        for item in read
        if kit.child_text(item, Tag.APPLICATION_NAMESPACE) == TAG_NAMESPACE
    )
    mark = next(marks, None)
    if mark is None:
        raise wrong(s, "the key has no mark")
    ensure(s, '"recipe":"dek"' in mark, f"the mark does not name the recipe: {mark}")
    information = Item.structure(
        Tag.APPLICATION_SPECIFIC_INFORMATION,
        Item.text(Tag.APPLICATION_NAMESPACE, TAG_NAMESPACE),
        Item.text(Tag.APPLICATION_DATA, mark),
    )
    found = need(locate(s, Attributes().add_item(information)))
    ensure(
        s,
        key in map(str, found.unique_identifiers or ()),
        f"Locate by the mark does not find the key: {ids_line(found.unique_identifiers)}",
    )


def _inventory(s: Session, argument: Any) -> bool:
    old = create_aes(s, 128, None, None)
    if old is None:
        return False

    def body(s: Session, guard: Guard) -> None:
        new = str(make(s, guard, "dek", s.new_name()).unique_identifier)
        inventory = step(s, "the inventory", guard.inventory)
        ensure(s, inventory.complete, "the inventory is not complete")

        def of(identifier: str) -> InventoryKey:
            for key in inventory.keys:
                if str(key.unique_identifier) == identifier:
                    return key
            raise wrong(s, f"{identifier} is not in the inventory")

        made, unmarked = of(new), of(old)
        ensure(
            s,
            made.made_under is MadeUnder.IN_FORCE and made.today.rules is Rules.ALLOWED,
            f"the new key: {made.made_under.value}, {made.today}",
        )
        ensure(
            s,
            unmarked.made_under is MadeUnder.UNMARKED
            and unmarked.today.rules is Rules.REFUSED
            and unmarked.today.rule == "length",
            f"the AES-128 key: {unmarked.made_under.value}, {unmarked.today}",
        )
        ensure(
            s,
            made.quantum_safe is True and unmarked.quantum_safe is True,
            f"quantum safe: AES-256 {made.quantum_safe}, AES-128 {unmarked.quantum_safe}",
        )
        csv, cbom = inventory.csv(), inventory.cbom()
        ensure(
            s,
            len(csv.split("\r\n")) == len(inventory.keys) + 2 and f"{new},Symmetric Key," in csv,
            "the CSV has not a row for each key",
        )
        ensure(
            s,
            '"specVersion": "1.6"' in cbom and f'"bom-ref": "key:{new}"' in cbom,
            "the CBOM has not the key",
        )

    return _under_policy(s, 256, body)


# ---- A new version ------------------------------------------------------------


def _from_folder(s: Session, argument: Any) -> bool:
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder, "interop.yaml")
        file.write_text(policy_text(128), encoding="utf-8")
        try:
            # Without `every` it is read again when the check says.
            with Store(Source.folder(folder)) as store, store.guard(Mode.ENFORCE) as guard:

                def body() -> None:
                    for length in (128, 256):
                        if length == 256:
                            file.write_text(policy_text(256), encoding="utf-8")
                            changes = store.refresh()
                            ensure(
                                s,
                                any(change.kind == ChangeKind.APPLIED for change in changes),
                                f"the new version was not applied: {changes}",
                            )
                        key = str(make(s, guard, "dek", s.new_name()).unique_identifier)
                        _expect_length(s, key, length)

                return guarded(s, guard, body)
        except AgilityError as error:
            return s.fail_wrong(f"the store: {error}")


# ---- Rotation, migration, encrypting again --------------------------------------


def _rotated(s: Session, guard: Guard) -> None:
    name = s.new_name()
    old = str(_make_active(s, guard, "dek", name).unique_identifier)
    before = _encrypt(s, old)
    rotated = step(s, "Re-key by policy", lambda c: guard.rotate(c, "dek", name))
    new = _replaced(s, guard, name, rotated)
    _expect_decrypts(s, before)
    _expect_decrypts(s, _encrypt(s, new))


def _pair_rotated(s: Session, guard: Guard) -> None:
    name = s.new_name()
    _make_active(s, guard, "signing", name)
    rotated = step(s, "Re-key Key Pair by policy", lambda c: guard.rotate(c, "signing", name))
    _replaced(s, guard, name, rotated)


def _not_due(s: Session, guard: Guard) -> None:
    name = s.new_name()
    _make_active(s, guard, "dek", name)
    due = step(s, "Re-key if due", lambda c: guard.rotate_if_due(c, "dek", name))
    if due is not None:
        s.track(due.created.unique_identifier)
        raise wrong(s, "a key just made was rotated")


def _rotated_over_the_pool(s: Session, guard: Guard) -> None:
    name = s.new_name()
    _make_active(s, guard, "dek", name)

    async def rotate() -> Rotated:
        options = replace(s.options(), request_hook=guard.hook)
        async with await AsyncPool.connect(options, 2) as pool:
            return await guard.rotate_async(pool, "dek", name)

    _replaced(s, guard, name, step(s, "Re-key by policy", lambda _: asyncio.run(rotate())))


def _migrated(s: Session, guard: Guard) -> None:
    name = s.new_name()
    old = str(_make_active(s, guard, "dek", name).unique_identifier)
    before = _encrypt(s, old)
    with Policy.from_yaml(policy_text(256)) as policy:
        guard.set_policy(policy)
    migrated = step(s, "the migration", lambda c: guard.migrate(c, "dek", name))
    if migrated is None:
        raise wrong(s, "the AES-128 key was not migrated")
    new = _replaced(s, guard, name, migrated)
    _expect_length(s, new, 256)
    _expect_decrypts(s, before)
    again = step(s, "the migration, again", lambda c: guard.migrate(c, "dek", name))
    if again is not None:
        s.track(again.created.unique_identifier)
        raise wrong(s, "it was migrated twice")


def _encrypted_again(through_the_client: bool) -> Callable[[Session, Guard], None]:
    def body(s: Session, guard: Guard) -> None:
        name = s.new_name()
        old = str(_make_active(s, guard, "dek", name).unique_identifier)
        before = _encrypt(s, old)
        rotated = step(s, "Re-key by policy", lambda c: guard.rotate(c, "dek", name))
        new = str(rotated.created.unique_identifier)
        s.track(new)
        moved = step(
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
            raise wrong(s, "the data was taken for encrypted already")
        ensure(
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
    signed = step(s, "two signatures", lambda c: guard.sign_dual(c, keys, PLAINTEXT))
    step(s, "verifying the two", lambda c: guard.verify_dual(c, PLAINTEXT, signed))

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

    if step(s, "verifying one altered", verify_altered):
        raise wrong(s, "an altered signature was taken for valid")
    checks = step(
        s,
        "verifying one altered, if one is enough",
        lambda c: guard.verify_dual(c, PLAINTEXT, altered, one_is_enough=True),
    )
    ensure(
        s,
        checks[0].state is not SignatureState.VALID and checks[1].state is SignatureState.VALID,
        f"the checks are {checks}",
    )


# The recipe of a post-quantum key pair, which only KMIP 3.0 has.
POST_QUANTUM = """  signing-pq:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
"""


def _hybrid_signatures(s: Session, argument: Any) -> bool:
    """The same with a signature that a quantum computer does not forge."""

    def body(s: Session, guard: Guard) -> None:
        text = policy_text(256).replace("rules:", f"{POST_QUANTUM}rules:", 1)
        with Policy.from_yaml(text) as policy:
            guard.set_policy(policy)
        today, tomorrow = s.new_name(), s.new_name()
        _make_active(s, guard, "signing", today)
        _make_active(s, guard, "signing-pq", tomorrow)
        rsa, ml_dsa = CryptographicAlgorithm.RSA, CryptographicAlgorithm.ML_DSA_65
        keys = (
            SignWith(
                "signing", today, kit.padded(rsa, PaddingMethod.PSS, HashingAlgorithm.SHA_256)
            ),
            SignWith(
                "signing-pq",
                tomorrow,
                kit.make_parameters(kit.CryptoParameters(cryptographic_algorithm=ml_dsa)),
            ),
        )
        signed = step(s, "two signatures", lambda c: guard.sign_dual(c, keys, PLAINTEXT))
        step(s, "verifying the two", lambda c: guard.verify_dual(c, PLAINTEXT, signed))

    return since(s, Version.V3_0, "ML-DSA-65") and _under_policy(s, 256, body)


def _certificate_ends_soon(s: Session, argument: Any) -> bool:
    """The certificates that end soon (docs/certificates.md): no policy is needed."""
    der = local.ok(s, local.certificate(local.rsa_key(), s.new_name()))
    if der is None:
        return False
    identifier = kit.register(s, x509_object(der))
    if identifier is None:
        return False
    try:
        listed = step(s, "the certificates", lambda c: certificates(c, timedelta(days=60)))
    except Stop:
        return False
    if not s.ensure(listed.complete, "the list is not complete"):
        return False
    one = next(
        (one for one in listed.certificates if str(one.unique_identifier) == identifier), None
    )
    if one is None:
        return s.fail_wrong(f"{identifier} is not in the list")
    return s.ensure(
        one.expiring is True and one.not_after is not None,
        f"whether it ends soon: {one.expiring}, its date: {one.not_after}, {one.error}",
    )


def _renew(s: Session, old: str, common_name: str) -> Renewed:
    """The renewal, and if the server refuses it, again with a PKCS#10 request made here."""
    try:
        return step(s, "the renewal", lambda c: renew_certificate(c, old))
    except Stop:
        if not s.was_refused():
            raise
    refusal = s.set_aside()
    request = need(local.ok(s, local.certificate_request(local.rsa_key(), common_name)))
    try:
        renewed = step(
            s,
            "the renewal with a certificate request",
            lambda c: renew_certificate(c, old, certificate_request=request),
        )
    except Stop:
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
    except Stop:
        return False
    new = str(renewed.created.unique_identifier)
    s.track(new)
    for problem in renewed.problems:
        s.note(f"{problem.kind.value}: {problem.message}")
    # Issued one after the other, the two can end at the same time.
    kinds = [p.kind.value for p in renewed.problems if p.kind is not RotationProblemKind.DATES]
    by = str(renewed.replaced.replaced_by)
    return s.ensure(
        not kinds, f"the new certificate was made, with problems: {', '.join(kinds)}"
    ) and s.ensure(new != old and by == new, f"{old} is replaced by {by}, and the new one is {new}")


def _without_policies(s: Session, argument: Any) -> bool:
    """What is in the server, for a program without policies."""
    key = kit.create_aes(s, 256, CIPHER_USAGE)
    der = local.ok(s, local.certificate(local.rsa_key(), s.new_name())) if key else None
    certificate = kit.register(s, x509_object(der)) if der else None
    if key is None or certificate is None:
        return False
    try:
        keys = step(s, "the inventory", inventory)
        others = step(s, "the certificates", lambda c: certificates(c, timedelta(days=60)))
    except Stop:
        return False
    if not s.ensure(keys.complete and others.complete, "the inventory is not complete"):
        return False
    one = next((one for one in keys.keys if str(one.unique_identifier) == key), None)
    if one is None:
        return s.fail_wrong(f"{key} is not in the inventory")
    cbom = keys.cbom(others)
    return s.ensure(
        one.quantum_safe is True and one.length == 256, f"the key is {one}"
    ) and s.ensure(
        f'"bom-ref": "key:{key}"' in cbom and f'"bom-ref": "certificate:{certificate}"' in cbom,
        "the CBOM has not the key and the certificate",
    )


def _of_the_issuer(s: Session, argument: Any) -> bool:
    """A certificate of the authority the user says. KMIP has no field to choose
    one: it is asked for as the parent of the new certificate, a *Certificate
    Link* (KMIP 2.1, *Link*)."""
    issuer = option("issuer") or ""
    request = local.ok(s, local.certificate_request(local.rsa_key(), s.new_name()))
    if request is None:
        return False
    parent = kit.make_link_attribute(s, LinkType.CERTIFICATE_LINK, issuer)
    made = certify(
        s, "Certify", None, CertificateRequestType.PKCS_10, request, Attributes().add_item(parent)
    )
    # Read, and nothing else: it is the user's.
    authority = get_certificate(s, issuer) if made is not None else None
    certificate = get_certificate(s, made) if made is not None and authority else None
    if authority is None or certificate is None:
        return False
    signed = local.ok(s, signed_by(certificate, authority))
    return signed is not None and s.ensure(
        signed, "the certificate is not signed by the authority of --issuer"
    )


# ---- The policies of --policy ----------------------------------------------------

_CAN = "Policy: whether the server can make its keys"
# The rows that --policy runs with its own recipes (`_theirs`).
_OF_THEIR_RECIPES = {
    "Policy: a key by recipe": Area.POLICIES,
    "Policy: a key pair by recipe": Area.POLICIES,
    _CAN: Area.POLICIES,
    "Policy: a key rotated by its name": Area.ROTATE,
    "Policy: a key pair rotated by its name": Area.ROTATE,
}


def ours(s: Session, area: Area, row: str, variant: str, sent: str, body: Body) -> None:
    """A check that needs the rules of this program: with policies of the user
    it is not run, since theirs may say anything else."""
    if option("policy") is None:
        s.check(area, row, variant, sent, body)
    elif row not in _OF_THEIR_RECIPES:
        why = "needs the policy of this program, and --policy gives another"
        s.not_run(area, row, variant, sent, why)


def _theirs(s: Session, path: Path) -> None:
    """Keys as the recipes of the user say, under the user's rules."""
    try:
        if not path.is_dir():
            with Policy.from_file(path) as policy, Guard(policy, Mode.ENFORCE) as guard:
                _their_recipes(s, guard)
            return
        # Read when the guard is made, and not by itself.
        with Store(Source.folder(path)) as store, store.guard(Mode.ENFORCE) as guard:
            _their_recipes(s, guard)
    except AgilityError as error:
        why = f"the policies of --policy: {error}"
        s.check(Area.POLICIES, _CAN, "of --policy", "nothing", lambda s, _: s.fail_wrong(why))
        for row, area in _OF_THEIR_RECIPES.items():
            if row != _CAN:
                s.not_run(
                    area, row, "of --policy", "nothing", "the policies of --policy cannot be read"
                )


def _their_recipes(s: Session, guard: Guard) -> None:
    # [agility-policies/of-the-option/can-make]
    # With the policies of --policy, what the library says that the server can make is what the
    # server does.
    # No message here: it is what those policies say.
    s.check(
        Area.POLICIES,
        _CAN,
        "of --policy: what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)",
        lambda s, _: guarded(s, guard, lambda: _whether_it_can(s, guard)),
    )
    recipes = []
    for policy in guard.policies():
        with policy:
            recipes += [policy.recipe(name) for name in policy.recipes]
    for pairs, made, rotated, what in (
        (False, "Policy: a key by recipe", "Policy: a key rotated by its name", "a key"),
        (
            True,
            "Policy: a key pair by recipe",
            "Policy: a key pair rotated by its name",
            "a key pair",
        ),
    ):
        some = [
            recipe
            for recipe in recipes
            if recipe is not None and isinstance(recipe.makes, CreateKeyPairRequest) is pairs
        ]
        if not some:
            why = f"no recipe of --policy makes {what}"
            s.not_run(Area.POLICIES, made, "of --policy", "nothing", why)
            s.not_run(Area.ROTATE, rotated, "of --policy", "nothing", why)
        for recipe in some:
            variant = f"the recipe {recipe.name} of --policy"
            # [agility-policies/of-the-option/recipe]
            # Each recipe of --policy makes its key, as it says.
            # No message here: it is what those policies say.
            s.check(
                Area.POLICIES,
                made,
                variant,
                "Create or Create Key Pair (as the recipe says); Get Attributes",
                lambda s, its: guarded(s, guard, lambda: _as_the_recipe_says(s, guard, its)),
                recipe,
            )
            # [agility-rotate/of-the-option]
            # A key of each recipe of --policy is rotated, and its name is that of the new one.
            # No message here: it is what those policies say.
            s.check(
                Area.ROTATE,
                rotated,
                variant,
                "Create or Create Key Pair (as the recipe says); Activate; Re-key or Re-key Key "
                "Pair; the key by its name",
                lambda s, its: guarded(s, guard, lambda: _their_key_rotated(s, guard, its)),
                recipe,
            )


def _as_the_recipe_says(s: Session, guard: Guard, recipe: Recipe) -> None:
    """The key has the algorithm and the length its recipe says."""
    key = str(make(s, guard, recipe.name, s.new_name()).unique_identifier)
    makes = recipe.makes
    said = makes.common_attributes if isinstance(makes, CreateKeyPairRequest) else makes.attributes
    for item in said or ():
        if item.tag not in (Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH):
            continue
        has = kit.attribute(s, key, item.tag)
        if isinstance(has, kit.Failed):
            raise Stop
        ensure(
            s,
            kit.item_equal(has, item),
            f"the key has {kit.item_line(has)}, and the recipe says {kit.item_line(item)}",
        )


def _their_key_rotated(s: Session, guard: Guard, recipe: Recipe) -> None:
    name = s.new_name()
    made = make(s, guard, recipe.name, name)
    for key in (made.unique_identifier, made.public_key):
        # The recipe may activate it.
        if key is not None and not kit.activate(s, str(key)):
            s.forgive()
    done = step(s, "Re-key by policy", lambda c: guard.rotate(c, recipe.name, name))
    _replaced(s, guard, name, done)


def run(s: Session) -> None:
    path = option("policy")
    if path is not None:
        _theirs(s, Path(path))

    def check(
        area: Area,
        row: str,
        variant: str,
        sent: str,
        body: Callable[[Session, Guard], None],
        length: int = 256,
        mode: Mode = Mode.ENFORCE,
    ) -> None:
        ours(s, area, row, variant, sent, lambda s, _: _under_policy(s, length, body, mode))

    # [agility-policies/a-key-by-recipe]
    # The program asks for the recipe and says no algorithm: the server has a key of the algorithm
    # and the length that the policy says, with the name of the program.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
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
    check(
        Area.POLICIES,
        "Policy: a key by recipe",
        "AES-256, named by the program",
        "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic "
        "Length); Locate (Name)",
        _key_by_recipe,
    )
    # [agility-policies/a-key-pair-by-recipe]
    # Both keys of the pair are as the recipe says, and each is found by its name.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="CreateKeyPair"/>
    #   <RequestPayload>
    #     <CommonAttributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString"
    #             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (172 characters)"/>
    #       </ApplicationSpecificInformation>
    #     </CommonAttributes>
    #     <PrivateKeyAttributes>
    #       <CryptographicUsageMask type="Integer" value="Sign"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </PrivateKeyAttributes>
    #     <PublicKeyAttributes>
    #       <CryptographicUsageMask type="Integer" value="Verify"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-public"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </PublicKeyAttributes>
    #   </RequestPayload>
    check(
        Area.POLICIES,
        "Policy: a key pair by recipe",
        "RSA-2048, each key with its Name",
        "Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
        _pair_by_recipe,
    )
    # [agility-policies/whether-the-server-can-make-its-keys]
    # What the library says that the server can make, before anything is made, is what the server
    # does.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Query"/>
    #   <RequestPayload>
    #     <QueryFunction type="Enumeration" value="QueryOperations"/>
    #     <QueryFunction type="Enumeration" value="QueryObjects"/>
    #     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    #   </RequestPayload>
    check(
        Area.POLICIES,
        "Policy: whether the server can make its keys",
        "what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)",
        _whether_it_can,
    )
    # [agility-policies/what-a-rule-refuses-is-not-sent]
    # The library refuses a key shorter than the policy says, with the reason, and the server never
    # has it.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #   </RequestPayload>
    check(
        Area.POLICIES,
        "Policy: what a rule refuses is not sent",
        "an AES-128 key, where the policy asks for 256 bits",
        "Create (AES-128, refused before it is sent); Locate (Name)",
        _refused_before_sent,
    )
    # [agility-policies/a-field-a-rule-fills]
    # The rule adds an attribute that the program did not write, and the key has it.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString"
    #             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (133 characters)"/>
    #       </ApplicationSpecificInformation>
    #     </Attributes>
    #   </RequestPayload>
    check(
        Area.POLICIES,
        "Policy: a field a rule fills in",
        "Contact Information",
        "Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
        _filled_in,
    )
    # [agility-policies/warn-mode-sends-and-reports]
    # In warn mode the request goes as the program wrote it, and the program is told what the rule
    # would have added.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #   </RequestPayload>
    check(
        Area.POLICIES,
        "Policy: warn mode sends and reports",
        "a field it would fill in",
        "Create (AES-256, sent as it is); Get Attributes (Contact Information)",
        _warned,
        mode=Mode.WARN,
    )
    # [agility-policies/the-mark-of-the-policies-in-a-key]
    # A key made by a recipe says which one, and is found by it.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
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
    check(
        Area.POLICIES,
        "Policy: the mark of the policies in a key",
        "Application Specific Information",
        "Create (as the recipe says, marked); Get Attributes (Application Specific "
        "Information); Locate (by it)",
        _mark,
    )
    # [agility-inventory/the-inventory]
    # The inventory has every key, and says which was made under the policy in force, which the
    # policy would refuse today and which resist a quantum computer. Both forms, CSV and CBOM, have
    # them.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <MaximumItems type="Integer" value="500"/>
    #     <Attributes>
    #       <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     </Attributes>
    #   </RequestPayload>
    ours(
        s,
        Area.INVENTORY,
        "Policy: the inventory",
        "a key made under the policy, and one the policy would refuse today; whether each "
        "resists a quantum computer; the inventory as CSV and as a CBOM",
        "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get "
        "Attributes of every key",
        _inventory,
    )
    # [agility-store/a-new-version-while-the-program-runs]
    # When the file of the policy changes, the next key is made as the new version says, without
    # starting the program again.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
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
        "Policy: a new version while the program runs",
        "from a folder",
        "Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: "
        "AES-256); Get Attributes (Cryptographic Length)",
        _from_folder,
    )
    # [agility-rotate/a-key-rotated-by-its-name]
    # The program goes on with the same name: it is now that of the new key. What the old one
    # encrypted can still be decrypted.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKey"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    check(
        Area.ROTATE,
        "Policy: a key rotated by its name",
        "AES-256, with what the old key encrypted",
        "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt "
        "with the old key; Encrypt and Decrypt with the new one",
        _rotated,
    )
    # [agility-rotate/a-key-pair-rotated-by-its-name]
    # The name is now that of the new pair.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKeyKeyPair"/>
    #   <RequestPayload>
    #     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    check(
        Area.ROTATE,
        "Policy: a key pair rotated by its name",
        "RSA-2048",
        "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
        _pair_rotated,
    )
    # [agility-rotate/a-key-that-is-not-due-is-not-rotated]
    # A key that was just made is not rotated when the policy says every 90 days.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="Name"/>
    #     <AttributeReference type="Enumeration" value="State"/>
    #     <AttributeReference type="Enumeration" value="ObjectType"/>
    #     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
    #     <AttributeReference type="Enumeration" value="CryptographicLength"/>
    #     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
    #     <AttributeReference type="Enumeration" value="Sensitive"/>
    #     <AttributeReference type="Enumeration" value="Extractable"/>
    #     <AttributeReference type="Enumeration" value="InitialDate"/>
    #     <AttributeReference type="Enumeration" value="ActivationDate"/>
    #     <AttributeReference type="Enumeration" value="ProtectStopDate"/>
    #     <AttributeReference type="Enumeration" value="DeactivationDate"/>
    #     <AttributeReference type="Enumeration" value="Link"/>
    #     <AttributeReference type="Enumeration" value="ApplicationSpecificInformation"/>
    #     <AttributeReference>
    #       <VendorIdentification type="TextString" value="kmipkit"/>
    #       <AttributeName type="TextString" value="agility-policy"/>
    #     </AttributeReference>
    #     <AttributeReference type="Enumeration" value="Description"/>
    #   </RequestPayload>
    check(
        Area.ROTATE,
        "Policy: a key that is not due is not rotated",
        "just made, with rotate_every 90 days",
        "Create (as the recipe says); Activate; Get Attributes (its dates)",
        _not_due,
    )
    # [agility-rotate/a-key-rotated-over-the-asynchronous-pool]
    # The same rotation, with a client of the asynchronous pool: the name is now that of the new
    # key.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKey"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    check(
        Area.ROTATE,
        "Policy: a key rotated over the asynchronous pool",
        "AES-256",
        "Create (as the recipe says); Activate; Re-key, by a client of the asynchronous pool; the "
        "key by its name",
        _rotated_over_the_pool,
    )
    # [agility-migrate/a-key-migrated-to-what-the-recipe-says]
    # When the recipe asks for another length, a new key takes the name and the links, the old one
    # still decrypts, and doing it again does nothing.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-migrating"/>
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
        # [agility-migrate/data-encrypted-again]
        # What the old key encrypted is encrypted with the new one, in one message that does not
        # give the plaintext or through the program, and is decrypted with it.
        # It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
        # giving the plaintext | Policy: data encrypted again through the program: the plaintext
        # comes and goes back.
        # It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
        # without giving the plaintext (in the others change Data, Ephemeral):
        #   <Operation type="Enumeration" value="Decrypt"/>
        #   <Ephemeral type="Boolean" value="true"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <BlockCipherMode type="Enumeration" value="GCM"/>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <RandomIV type="Boolean" value="true"/>
        #       <TagLength type="Integer" value="16"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(32 bytes)"/>
        #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        #     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        #   </RequestPayload>
        check(
            Area.MIGRATE,
            row,
            variant,
            "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key "
            "and Encrypt with the new one; Decrypt",
            _encrypted_again(through_the_client),
        )
    # [agility-migrate/two-signatures-of-a-document]
    # The document has two signatures, of two keys. If one is altered, the two are not taken for
    # valid, and one is enough only if the policy says so.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="PSS"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <SaltLength type="Integer" value="32"/>
    #       <MaskGenerator type="Enumeration" value="MGF1"/>
    #       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(22 bytes)"/>
    #   </RequestPayload>
    check(
        Area.MIGRATE,
        "Policy: two signatures of a document",
        "RSA-2048 and RSA-3072, PSS with SHA-256",
        "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of "
        "both; the same with one altered",
        _two_signatures,
    )
    # [agility-migrate/two-signatures-one-of-them-post-quantum]
    # The document has a signature of today and a post-quantum one, and the server verifies both.
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(22 bytes)"/>
    #   </RequestPayload>
    ours(
        s,
        Area.MIGRATE,
        "Policy: two signatures, one of them post-quantum",
        "RSA-2048 (PSS with SHA-256) and ML-DSA-65",
        "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both",
        _hybrid_signatures,
    )
    # [agility-certificates/the-one-that-ends-soon]
    # Of the certificates of the server, the list says that the one of 30 days ends within 60, and
    # when.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <MaximumItems type="Integer" value="500"/>
    #     <Attributes>
    #       <ObjectType type="Enumeration" value="Certificate"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.CERTIFICATES,
        "Certificates: the one that ends soon",
        "of 30 days, asked for those that end within 60",
        "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of "
        "every certificate",
        _certificate_ends_soon,
    )
    # [agility-certificates/one-issued-again]
    # The library asks for the certificate again: there is another one, and the two are linked.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReCertify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        Area.CERTIFICATES,
        "Certificates: one issued again",
        "a certificate the server issued",
        "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the "
        "server refuses without one; Get and Get Attributes of both; their links",
        _certificate_issued_again,
    )
    # [agility-inventory/without-policies-with-the-certificates]
    # Without any policy, the inventory has a key and a certificate, and both are in one CBOM.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <MaximumItems type="Integer" value="500"/>
    #     <Attributes>
    #       <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.INVENTORY,
        "Inventory: without policies, with the certificates",
        "a key and a certificate, in one CBOM",
        "Create (AES-256); Register (a self-signed certificate made here); Locate, Get "
        "Attributes and Get of every key and certificate",
        _without_policies,
        needs=("Create", "Register", "Locate", "Get Attributes", "Get"),
    )
    # [agility-certificates/one-of-the-authority-of-issuer]
    # The authority of the server that --issuer names signs a certificate request made here.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Certify"/>
    #   <RequestPayload>
    #     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    #     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    #     <Attributes>
    #       <Link>
    #         <LinkType type="Enumeration" value="CertificateLink"/>
    #         <LinkedObjectIdentifier type="TextString" value="authority"/>
    #       </Link>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.CERTIFICATES,
        "Certificates: one of the authority of --issuer",
        "of a PKCS#10 request made here",
        "Get (the certificate of --issuer); Certify, with a Certificate Link to it; Get (the new "
        "certificate)",
        _of_the_issuer,
        needs=("--issuer", "Certify", "Get"),
    )
