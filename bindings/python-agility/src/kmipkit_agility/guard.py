"""The guard: policies applied to every request of a client."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from ctypes import addressof, byref, c_char_p, c_void_p, cast, sizeof, string_at
from dataclasses import dataclass
from datetime import timedelta
from enum import IntEnum
from typing import Any

from kmipkit import Client, Fill, Id, Item, Refuse, Send, Verdict
from kmipkit.aio import AsyncPool
from kmipkit.constants import Version
from kmipkit.operations import CreateKeyPairRequest, CreateRequest

from . import _ffi
from ._ffi import lib
from ._owned import (
    Listening,
    Owned,
    bare,
    c_bytes,
    c_text,
    encoded,
    expect,
    flag,
    known,
    made,
    read_item,
    tell,
    whole,
    wipe,
)
from .errors import INTERNAL, AgilityError, SignatureCheck, check
from .migration import (
    ACCEPT_DENIED,
    ONE_IS_ENOUGH,
    THROUGH_THE_CLIENT,
    WITHOUT_PRIVATE_KEY,
    Encrypted,
    KeySignature,
    OldKey,
    SignWith,
    encrypted_to_c,
    keeping,
    old_keys_to_c,
    parameters,
    sign_with_to_c,
    signature_to_c,
)
from .policy import Policy, read_key_request
from .rotation import (
    KEY,
    KEY_OR_CREATE,
    MIGRATE,
    PLAN_MIGRATION,
    REENCRYPT,
    ROTATE,
    ROTATE_IF_DUE,
    SIGN_DUAL,
    VERIFY_DUAL,
    WITHOUT_TRIAL,
    Created,
    Done,
    Inventory,
    KeyInUse,
    MigrationPlan,
    Now,
    Rotated,
    Sender,
    answered,
    now,
    plan_of,
    read_inventory,
    rotated_of,
    run,
    stopping,
)
from .steps import Steps

#: The namespace of the mark in an *Application Specific Information*.
TAG_NAMESPACE = "kmipkit-agility"
#: The vendor of the mark as a vendor attribute.
TAG_VENDOR = "kmipkit"
#: The name of the mark as a vendor attribute.
TAG_ATTRIBUTE = "agility-policy"
#: What the name of the public key of a pair ends with.
PUBLIC_SUFFIX = "-public"
#: What is added to a name while `Guard.migrate` makes the new key.
MIGRATING_SUFFIX = "-migrating"


class Mode(IntEnum):
    """What a guard does with what its policies find."""

    #: Nothing: every request is sent as it is.
    OFF = 0
    #: Only report: what would be refused or filled in is sent as it is.
    WARN = 1
    #: Refuse what the policies do not allow, and fill in what they say.
    ENFORCE = 2


class PolicyTag(IntEnum):
    """Where a guard writes, in each object it makes, which policies it was
    made under (docs/agility.md)."""

    #: An *Application Specific Information* of namespace `kmipkit-agility` (the default).
    APPLICATION_SPECIFIC_INFORMATION = 0
    #: A vendor attribute `kmipkit` / `agility-policy`.
    VENDOR_ATTRIBUTE = 1
    #: The *Description*.
    DESCRIPTION = 2
    #: Nowhere.
    OFF = 3


class FindingKind(IntEnum):
    """What a finding is."""

    #: The request was refused, or would have been.
    REFUSED = 1
    #: A rule of `effect: warn` matched.
    WARNED = 2
    #: A field was filled in, or would have been.
    FILLED = 3
    #: The policy could not be had, and the store refuses.
    UNAVAILABLE = 4
    #: The object was sent unmarked: the program wrote the attribute the mark
    #: goes in (`Guard.tag`) itself. The rule is "".
    NOT_MARKED = 5


@dataclass(frozen=True)
class Finding:
    """What a rule of a policy did or found in a request: the policy's
    `name`, the rule's `rule` ("" for `UNAVAILABLE` and `NOT_MARKED`), what
    it is (a number for a kind of a later library), the operation (an
    `Operation`, or 0), a message, and whether it was applied (false in
    `Mode.WARN` for a refusal or a field filled in)."""

    policy: str
    rule: str
    kind: FindingKind | int
    operation: int
    message: str
    enforced: bool


def _text(value: bytes | None) -> str:
    return "" if value is None else value.decode("utf-8", "replace")


def _finding(finding: Any) -> Finding:
    return Finding(
        _text(finding.policy),
        _text(finding.rule),
        known(FindingKind, finding.kind),
        int(finding.operation),
        _text(finding.message),
        bool(finding.enforced),
    )


def _found(number: int | None, pointer: Any) -> None:
    tell(
        number,
        lambda: _finding(pointer.contents),
        "a listener of findings failed; the request goes on",
    )


#: The function every guard gives the library, alive as long as the module.
_FOUND = _ffi.FindingListener(_found)


class Guard(Owned):
    """Policies applied to every request of the clients it is the request
    hook of (`hook`), and keys made by recipe (`create_key`). Its methods may
    be called from any thread; closed, it refuses every request.

        with Policy.from_file("payments.yaml") as policy, Guard(policy, Mode.ENFORCE) as guard:
            options.request_hook = guard.hook
            with Client(options) as client:
                key = guard.create_key(client, "payments-dek", "orders-2026")
    """

    def __init__(self, policy: Policy, mode: Mode) -> None:
        """A guard with `policy` (copied: close yours when you like) in `mode`."""
        expect(Policy, policy, "policy")
        number = whole(mode, "mode")
        with policy._use() as held:
            self._init(made(lib().kmip_agility_guard_new, held, number))

    def _init(self, handle: int, store: object = None) -> None:
        super().__init__(handle, "kmip_agility_guard_free")
        self._listening = Listening()
        # A guard of a store follows it only while the store lives.
        self._store = store

    @classmethod
    def _of(cls, handle: int, store: object) -> Guard:
        guard = cls.__new__(cls)
        guard._init(handle, store)
        return guard

    def set_policy(self, policy: Policy) -> None:
        """Puts `policy` (copied) in force, alone, for the requests from now on."""
        expect(Policy, policy, "policy")
        with self._use() as handle, policy._use() as held:
            check(lambda error: lib().kmip_agility_guard_set_policy(handle, held, error))

    @property
    def mode(self) -> Mode | int:
        """The mode; setting it changes it for the requests from now on. A
        number for one of a later library."""
        with self._use() as handle:
            return known(Mode, lib().kmip_agility_guard_mode(handle))  # type: ignore[no-any-return]

    @mode.setter
    def mode(self, mode: Mode) -> None:
        number = whole(mode, "mode")
        with self._use() as handle:
            check(lambda error: lib().kmip_agility_guard_set_mode(handle, number, error))

    @property
    def tag(self) -> PolicyTag | int:
        """Where the guard writes the mark of the policies; a number for a
        place of a later library."""
        with self._use() as handle:
            return known(PolicyTag, lib().kmip_agility_guard_tag(handle))  # type: ignore[no-any-return]

    @tag.setter
    def tag(self, tag: PolicyTag) -> None:
        number = whole(tag, "tag")
        with self._use() as handle:
            check(lambda error: lib().kmip_agility_guard_set_tag(handle, number, error))

    def policies(self) -> list[Policy]:
        """The policies in force, by name: copies, for the caller to close."""
        # Taken at once: a store may change them between two calls.
        with self._use() as handle:
            stored = c_void_p(made(lib().kmip_agility_guard_policies, handle))
        try:
            return [
                Policy._copy(lib().kmip_agility_stored_policy(stored, index))
                for index in range(lib().kmip_agility_stored_count(stored))
            ]
        finally:
            lib().kmip_agility_stored_free(stored)

    def on_finding(self, listener: Any) -> None:
        """Calls `listener(finding)` with every finding from now on, on the
        thread that sends the request, before it is sent; None stops it, and
        once that returns it is called no more. It must be quick and must not
        block; what it raises is logged. It may use its guard (a request of
        its own is decided, and its findings told, on the same thread), but
        not change any listener, its own or another's, nor close it
        (`AgilityError` with `INVALID_ARGUMENT`)."""

        def give(number: int) -> None:
            with self._use() as handle:
                check(
                    lambda error: lib().kmip_agility_guard_on_finding(handle, _FOUND, number, error)
                )

        self._listening.set(listener, give)

    def decide(self, message: Item) -> Verdict:
        """What the policies say of `message`: the request hook's answer."""
        # It may carry a key, and the credentials of the client.
        data = encoded(message)
        decision = _ffi.Decision(size=sizeof(_ffi.Decision))
        try:
            with self._use() as handle:
                check(
                    lambda error: lib().kmip_agility_guard_decide(
                        handle, cast(data, c_char_p), len(data), byref(decision), error
                    )
                )
        finally:
            wipe(data)
        try:
            return _verdict(
                decision.verdict,
                None if not decision.reason else string_at(decision.reason),
                lambda: read_item(decision.message, decision.message_len),
            )
        finally:
            lib().kmip_agility_decision_free(byref(decision))

    @property
    def hook(self) -> Any:
        """The request hook of this guard, for `request_hook` of the client's
        options or `client.set_request_hook`. A message the guard cannot
        read is refused, not sent: the policies are always followed."""
        return self.decide

    def key_request(
        self, recipe: str, name: str, version: Version
    ) -> CreateRequest | CreateKeyPairRequest:
        """The request `create_key` sends: the key the recipe `recipe` says,
        named `name`, in the KMIP version `version`, with the mark of the
        policies; to send another way (in a batch, through a pool).
        `AgilityError` with `REFUSED` if no policy in force has the recipe."""
        made_request = _ffi.KeyRequest(size=sizeof(_ffi.KeyRequest))
        given = c_text(recipe), c_text(name), whole(version, "version")
        with self._use() as handle:
            check(
                lambda error: lib().kmip_agility_guard_key_request(
                    handle, *given, byref(made_request), error
                )
            )
        try:
            return read_key_request(made_request)
        finally:
            lib().kmip_agility_key_request_free(byref(made_request))

    def create_key(self, client: Client, recipe: str, name: str) -> Created:
        """Makes the key the recipe `recipe` of a policy in force says, named
        `name` (a pair: the private key `name`, the public key `name` +
        `PUBLIC_SUFFIX`), with `client`, whose hook this guard should be.
        `AgilityError` with `INTERNAL` if the server answered without the text
        of an identifier: it may have made the key.

        What a signal raises (`KeyboardInterrupt`, with Ctrl+C) is raised once
        the request is answered, and has the key in its attribute `created`
        if the server made it; so has the `asyncio.CancelledError` of
        `create_key_async`."""
        return now(self._create_key(Now(client), recipe, name))

    async def create_key_async(self, pool: AsyncPool, recipe: str, name: str) -> Created:
        """`create_key` over the connections of `pool`, without blocking the
        event loop. A task cancelled meanwhile ends once the server has
        answered, and its `CancelledError` has the key in `created`."""
        return await self._create_key(pool, recipe, name)

    async def _create_key(self, client: Sender, recipe: str, name: str) -> Created:
        return await stopping(
            client,
            lambda stops: self._made(client, recipe, name, stops),
            lambda created: ("created", created),
        )

    async def _made(
        self, client: Sender, recipe: str, name: str, stops: list[BaseException]
    ) -> Created:
        request = self.key_request(recipe, name, client.version)
        response = await answered(client, "", request, stops)
        if isinstance(request, CreateRequest):
            return Created(_made(response.unique_identifier))
        return Created(
            _made(response.private_key_unique_identifier),
            _made(response.public_key_unique_identifier),
        )

    def key(self, client: Client, name: str) -> str | Id:
        """The *Unique Identifier* of the *Active* key named `name`; of a
        pair, the private key's, and `name` + `PUBLIC_SUFFIX` leads to the
        public one. `AgilityError` with `NOT_FOUND` or `SEVERAL` if it is not
        one key, and `NOT_KNOWN` if the server did not look at the name. It
        asks the server each time, so it follows a rotation. It is as the server
        wrote it: an `Id.reference` if as a *Reference* of KMIP 3.0. `client`
        sends each request, and its hook sees it, as in the methods that
        follow."""
        return now(self._key(Now(client), name))

    async def key_async(self, pool: AsyncPool, name: str) -> str | Id:
        """`key` over the connections of `pool`, without blocking the event loop."""
        return await self._key(pool, name)

    def key_steps(self, version: Version, name: str) -> Steps[str | Id]:
        """`key` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(version, lambda by: self._key(by, name))

    async def _key(self, client: Sender, name: str) -> str | Id:
        return (await run(self, client, KEY, name=name)).key or ""

    def key_or_create(self, client: Client, recipe: str, name: str) -> KeyInUse:
        """The key in use named `name`, or a new one that the recipe `recipe` says
        if nobody has the name: for a program that starts and wants its key. The
        key was read, and it is *Active* and compared with the recipe. Unlike
        `create_key`, which leaves a key *Pre-Active*, this one gives it *Active*.
        Symmetric keys only. From 2.0.0 on.

        What is compared with the recipe: the type, the algorithm, the length and
        the usage mask; *Sensitive* and *Extractable*, if it says them; a
        *Protection Storage Mask* or a *NIST Key Type* that the server gives; and
        the recipe that the mark of the key names. Nothing else that the recipe
        sets is, as an *Object Group*: the server or somebody may have changed it
        since.

        It never destroys, renames nor activates what another made, and what it
        made stays. Nothing is made if an archived object has the name
        (`NOT_FOUND`), or if a key waits for it (`UNFINISHED`): `migrate`, called
        again, ends that. More than 16 objects with the name are `NOT_KNOWN`.

        KMIP has no request that makes a key only if there is none. Where names
        are unique, as KMIP says, two programs at once end with one key. On a
        server that repeats names (Eviden KMS does) they may make two, and one of
        them at least gets `SEVERAL`: make the keys of such a server from one
        place, or before the programs start.

        After a *Create* whose answer did not come, or something that failed after
        it, `AgilityError` with `INTERRUPTED`: its `left` is what is in the server,
        and `may_repeat` whether to make the call again. A signal is raised as in
        `rotate`, with the key in its attribute `found`, or with that error as its
        `__cause__`."""
        return now(self._key_or_create(Now(client), recipe, name))

    async def key_or_create_async(self, pool: AsyncPool, recipe: str, name: str) -> KeyInUse:
        """`key_or_create` over the connections of `pool`, without blocking the
        event loop. A task cancelled meanwhile ends as in `rotate_async`. From 2.0.0
        on."""
        return await self._key_or_create(pool, recipe, name)

    def key_or_create_steps(self, version: Version, recipe: str, name: str) -> Steps[KeyInUse]:
        """`key_or_create` a request at a time, which the program sends with a
        client of KMIP `version`. From 2.0.0 on."""
        return Steps(version, lambda by: self._key_or_create(by, recipe, name))

    async def _key_or_create(self, client: Sender, recipe: str, name: str) -> KeyInUse:
        found = (await run(self, client, KEY_OR_CREATE, recipe=recipe, name=name)).in_use()
        assert found is not None
        return found

    def rotate(self, client: Client, recipe: str, name: str, offset: int | None = None) -> Rotated:
        """Gives the key named `name`, made as the recipe `recipe` says, new
        material with *Re-key* (*Re-key Key Pair* for a pair): a new key,
        *Active*, that has its name. With `offset`, in seconds, it is *Active*
        only once they pass. The old key is left as the server leaves it.

        Look at `Rotated.problems`: once the server made the new key this
        does not fail, whatever happens to the requests that follow (the
        connection, the client closed, a hook that raises). Before it,
        `AgilityError` (`NOT_FOUND`, `SEVERAL`, `NOT_AS_RECIPE`, `NOT_KNOWN`,
        `EXPIRED`; `REFUSED` if no policy in force has the recipe), or what
        the request raised. If that was the *Re-key*, and not a refusal, the
        server may have made the key: ask `key` before trying again.

        What a signal raises (`KeyboardInterrupt`, with Ctrl+C) is always
        raised, once the request under way is answered or fails, so within
        the timeouts of the client, and nothing is sent after it. If the
        server had made the new key, its attribute `rotated` has what this
        would return."""
        return now(self._rotate(Now(client), recipe, name, offset))

    async def rotate_async(
        self, pool: AsyncPool, recipe: str, name: str, offset: int | None = None
    ) -> Rotated:
        """`rotate` over the connections of `pool`, without blocking the
        event loop. A task cancelled meanwhile ends once the request under
        way has its answer, and sends nothing after it: if the server had
        made the new key, its `CancelledError` has the attribute `rotated`,
        as what a signal raises in `rotate`."""
        return await self._rotate(pool, recipe, name, offset)

    def rotate_steps(
        self, version: Version, recipe: str, name: str, offset: int | None = None
    ) -> Steps[Rotated]:
        """`rotate` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(version, lambda by: self._rotate(by, recipe, name, offset))

    async def _rotate(
        self, client: Sender, recipe: str, name: str, offset: int | None = None
    ) -> Rotated:
        done = await run(self, client, ROTATE, recipe=recipe, name=name, offset=offset)
        return rotated_of(done.answer)

    def rotate_if_due(
        self, client: Client, recipe: str, name: str, offset: int | None = None
    ) -> Rotated | None:
        """`rotate` if the key is older than the `rotate_every` of its
        recipe; None if it is not, or the recipe has none. Nothing calls it
        by itself: call it from one program, or one scheduled task."""
        return now(self._rotate_if_due(Now(client), recipe, name, offset))

    async def rotate_if_due_async(
        self, pool: AsyncPool, recipe: str, name: str, offset: int | None = None
    ) -> Rotated | None:
        """`rotate_if_due` over the connections of `pool`, without blocking the event loop."""
        return await self._rotate_if_due(pool, recipe, name, offset)

    def rotate_if_due_steps(
        self, version: Version, recipe: str, name: str, offset: int | None = None
    ) -> Steps[Rotated | None]:
        """`rotate_if_due` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(version, lambda by: self._rotate_if_due(by, recipe, name, offset))

    async def _rotate_if_due(
        self, client: Sender, recipe: str, name: str, offset: int | None = None
    ) -> Rotated | None:
        done = await run(self, client, ROTATE_IF_DUE, recipe=recipe, name=name, offset=offset)
        return None if done.answer is None else rotated_of(done.answer)

    def migrate(
        self, client: Client, recipe: str, name: str, *, trial: bool = True
    ) -> Rotated | None:
        """Replaces the *Active* key named `name` with a new one, made as the
        recipe `recipe` says now, if it is not what the recipe says (its
        algorithm, length or usage mask, of either key of a pair); None if it
        is. The old key is left *Active* and without the name, for the data
        under it (`reencrypt`); nothing here revokes or destroys a key.

        Look at `Rotated.problems`: once the server made the new key this
        does not fail. With `NAME_NOT_MOVED` it stopped before its end: call
        it again, and it goes on with the same key. While the name moves, for
        a moment no key has it.

        Before the new key, it fails as `rotate` does, and with `UNFINISHED`
        if there are keys of an earlier migration it cannot go on with
        (`AgilityError.unfinished`). If the request that makes the key fails
        without an answer, the server may have made it: the next call finds
        it and says so. What a signal raises is as in `rotate`: its attribute
        `rotated` has the new key, if it was made, and no key may have the
        name until this is called again.

        A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is tried before it gets
        the name (from 2.0.0 on): it signs a text of the library's own, and the
        server has to say that the signature is valid, and that it is not of another
        text. So this program needs to be allowed to *Sign* and *Signature Verify*, or
        to say `trial=False`. `plan_migration` says what this would do."""
        return now(self._migrate(Now(client), recipe, name, trial))

    async def migrate_async(
        self, pool: AsyncPool, recipe: str, name: str, *, trial: bool = True
    ) -> Rotated | None:
        """`migrate` over the connections of `pool`, without blocking the
        event loop. A task cancelled meanwhile ends once the request under
        way has its answer, and sends nothing after it: if the server had
        made the new key, its `CancelledError` has the attribute `rotated`,
        as what a signal raises in `migrate`."""
        return await self._migrate(pool, recipe, name, trial)

    def migrate_steps(
        self, version: Version, recipe: str, name: str, *, trial: bool = True
    ) -> Steps[Rotated | None]:
        """`migrate` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(version, lambda by: self._migrate(by, recipe, name, trial))

    async def _migrate(self, client: Sender, recipe: str, name: str, trial: bool) -> Rotated | None:
        options = 0 if flag(trial, "trial") else WITHOUT_TRIAL
        done = await run(self, client, MIGRATE, recipe=recipe, name=name, options=options)
        return None if done.answer is None else rotated_of(done.answer)

    def plan_migration(self, client: Client, recipe: str, name: str) -> MigrationPlan | None:
        """What `migrate` would do to the key named `name`; None if there is
        nothing to do. It changes nothing: it only looks for the keys and reads
        their attributes, and it fails where `migrate` would before it makes a
        key. It is advice: `migrate` looks at everything again. From 2.0.0 on."""
        return now(self._plan_migration(Now(client), recipe, name))

    async def plan_migration_async(
        self, pool: AsyncPool, recipe: str, name: str
    ) -> MigrationPlan | None:
        """`plan_migration` over the connections of `pool`, without blocking the
        event loop. From 2.0.0 on."""
        return await self._plan_migration(pool, recipe, name)

    def plan_migration_steps(
        self, version: Version, recipe: str, name: str
    ) -> Steps[MigrationPlan | None]:
        """`plan_migration` a request at a time, which the program sends with a
        client of KMIP `version`. From 2.0.0 on."""
        return Steps(version, lambda by: self._plan_migration(by, recipe, name))

    async def _plan_migration(self, client: Sender, recipe: str, name: str) -> MigrationPlan | None:
        done = await run(self, client, PLAN_MIGRATION, recipe=recipe, name=name)
        return None if done.answer is None else plan_of(done.answer)

    def reencrypt(
        self,
        client: Client,
        recipe: str,
        name: str,
        data: Encrypted,
        *,
        cryptographic_parameters: Item | None = None,
        through_the_client: bool = False,
        old_keys: Iterable[OldKey] = (),
    ) -> Encrypted | None:
        """Encrypts `data`, which an old key did, under the key in use named
        `name`, which has to be what the recipe says now; None if that key
        encrypted it already. Store what it gives whole before letting go of
        `data`: nothing is given that was not checked, and if it fails `data`
        is as good as before.

        `cryptographic_parameters` are those of the new data, None for the
        key's own; for a mode with an IV, with `random_iv`. The plaintext does
        not leave the server, and `AgilityError` is `PLAINTEXT_NEEDED` if it
        cannot do it, as Cosmian KMS 5.30.0. With `through_the_client` it
        comes to this program and goes back. It is never given nor logged;
        the memory of the C libraries is wiped, but Python cannot wipe the
        `bytes` it was in, which stay until that memory is used again.

        What `data` says of its key and of its parameters is not believed (from
        1.6.0 on): `old_keys` are the keys whose data is encrypted again, each
        with the parameters of its data, and both have to be those of one of
        them. Without any, the key has to be the one in use, or one it
        replaced, as the server's links say, and the data has to have a tag that
        the server checks. Other data is `REFUSED`, and is not decrypted.

        `WRONG_DATA` if what the server encrypted is not the same data."""
        return now(
            self._reencrypt(
                Now(client),
                recipe,
                name,
                data,
                cryptographic_parameters=cryptographic_parameters,
                through_the_client=through_the_client,
                old_keys=old_keys,
            )
        )

    async def reencrypt_async(
        self,
        pool: AsyncPool,
        recipe: str,
        name: str,
        data: Encrypted,
        *,
        cryptographic_parameters: Item | None = None,
        through_the_client: bool = False,
        old_keys: Iterable[OldKey] = (),
    ) -> Encrypted | None:
        """`reencrypt` over the connections of `pool`, without blocking the event loop."""
        return await self._reencrypt(
            pool,
            recipe,
            name,
            data,
            cryptographic_parameters=cryptographic_parameters,
            through_the_client=through_the_client,
            old_keys=old_keys,
        )

    def reencrypt_steps(
        self,
        version: Version,
        recipe: str,
        name: str,
        data: Encrypted,
        *,
        cryptographic_parameters: Item | None = None,
        through_the_client: bool = False,
        old_keys: Iterable[OldKey] = (),
    ) -> Steps[Encrypted | None]:
        """`reencrypt` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(
            version,
            lambda by: self._reencrypt(
                by,
                recipe,
                name,
                data,
                cryptographic_parameters=cryptographic_parameters,
                through_the_client=through_the_client,
                old_keys=old_keys,
            ),
        )

    async def _reencrypt(
        self,
        client: Sender,
        recipe: str,
        name: str,
        data: Encrypted,
        *,
        cryptographic_parameters: Item | None = None,
        through_the_client: bool = False,
        old_keys: Iterable[OldKey] = (),
    ) -> Encrypted | None:
        through = flag(through_the_client, "through_the_client")
        with keeping() as keep:
            return (
                await run(
                    self,
                    client,
                    REENCRYPT,
                    recipe=recipe,
                    name=name,
                    encrypted=encrypted_to_c(data, keep),
                    cryptographic_parameters=parameters(cryptographic_parameters, keep),
                    options=THROUGH_THE_CLIENT if through else 0,
                    **old_keys_to_c(old_keys, keep),
                )
            ).encrypted

    def sign_dual(
        self, client: Client, keys: tuple[SignWith, SignWith], data: bytes
    ) -> tuple[KeySignature, KeySignature]:
        """Signs `data` with the keys in use of two recipes, of different
        kinds (algorithm or length): two signatures, in the order of `keys`,
        for the program to keep both. If either fails it fails, and gives
        none."""
        return now(self._sign_dual(Now(client), keys, data))

    async def sign_dual_async(
        self, pool: AsyncPool, keys: tuple[SignWith, SignWith], data: bytes
    ) -> tuple[KeySignature, KeySignature]:
        """`sign_dual` over the connections of `pool`, without blocking the event loop."""
        return await self._sign_dual(pool, keys, data)

    def sign_dual_steps(
        self, version: Version, keys: tuple[SignWith, SignWith], data: bytes
    ) -> Steps[tuple[KeySignature, KeySignature]]:
        """`sign_dual` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(version, lambda by: self._sign_dual(by, keys, data))

    async def _sign_dual(
        self, client: Sender, keys: tuple[SignWith, SignWith], data: bytes
    ) -> tuple[KeySignature, KeySignature]:
        with keeping() as keep:
            one, other = (sign_with_to_c(key, keep) for key in keys)
            done = await self._of_data(client, SIGN_DUAL, data, keys=(one, other))
        assert done.signatures is not None
        return done.signatures

    def verify_dual(
        self,
        client: Client,
        data: bytes,
        signatures: tuple[KeySignature, KeySignature],
        *,
        one_is_enough: bool = False,
        accept_denied: bool = False,
        without_private_key: bool = False,
    ) -> tuple[SignatureCheck, SignatureCheck]:
        """Verifies the two signatures of `data`. It returns only if they are
        what was asked for, by default both valid; otherwise `AgilityError`
        with `NOT_VERIFIED`, and what each is in `AgilityError.checks`. What it
        returns says, with `one_is_enough`, which is valid.

        `one_is_enough`: for a verifier that does not know one of the
        algorithms; who can forge either can forge the whole. `accept_denied`:
        a signature counts although the policies refuse its key or its
        parameters today, or none is in force. `without_private_key`: also if
        the server does not say the private key, as of a public key imported
        alone; then nobody says that it is *Compromised*.

        Whose the keys are is the program's to know: identifiers that came
        with the data from somebody else prove nothing."""
        return now(
            self._verify_dual(
                Now(client),
                data,
                signatures,
                one_is_enough=one_is_enough,
                accept_denied=accept_denied,
                without_private_key=without_private_key,
            )
        )

    async def verify_dual_async(
        self,
        pool: AsyncPool,
        data: bytes,
        signatures: tuple[KeySignature, KeySignature],
        *,
        one_is_enough: bool = False,
        accept_denied: bool = False,
        without_private_key: bool = False,
    ) -> tuple[SignatureCheck, SignatureCheck]:
        """`verify_dual` over the connections of `pool`, without blocking the event loop."""
        return await self._verify_dual(
            pool,
            data,
            signatures,
            one_is_enough=one_is_enough,
            accept_denied=accept_denied,
            without_private_key=without_private_key,
        )

    def verify_dual_steps(
        self,
        version: Version,
        data: bytes,
        signatures: tuple[KeySignature, KeySignature],
        *,
        one_is_enough: bool = False,
        accept_denied: bool = False,
        without_private_key: bool = False,
    ) -> Steps[tuple[SignatureCheck, SignatureCheck]]:
        """`verify_dual` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(
            version,
            lambda by: self._verify_dual(
                by,
                data,
                signatures,
                one_is_enough=one_is_enough,
                accept_denied=accept_denied,
                without_private_key=without_private_key,
            ),
        )

    async def _verify_dual(
        self,
        client: Sender,
        data: bytes,
        signatures: tuple[KeySignature, KeySignature],
        *,
        one_is_enough: bool = False,
        accept_denied: bool = False,
        without_private_key: bool = False,
    ) -> tuple[SignatureCheck, SignatureCheck]:
        options = (
            (ONE_IS_ENOUGH if flag(one_is_enough, "one_is_enough") else 0)
            | (ACCEPT_DENIED if flag(accept_denied, "accept_denied") else 0)
            | (WITHOUT_PRIVATE_KEY if flag(without_private_key, "without_private_key") else 0)
        )
        with keeping() as keep:
            one, other = (signature_to_c(signature, keep) for signature in signatures)
            done = await self._of_data(
                client, VERIFY_DUAL, data, signatures=(one, other), options=options
            )
        return done.checks

    async def _of_data(self, client: Sender, kind: int, data: bytes, **fields: Any) -> Done:
        """A task with `data`, whose copy for C is wiped."""
        held, length = c_bytes(data)
        try:
            lent = _ffi.Bytes(addressof(held), length)
            return await run(self, client, kind, data=lent, **fields)
        finally:
            wipe(held)

    def inventory(
        self, client: Client, page_size: int = 500, *, time_limit: timedelta | None = None
    ) -> Inventory:
        """The keys `client` sees, and of each, which policies it was made
        under, whether the rules would allow it today and whether it is due
        to rotate. It only reads: `page_size` keys in each *Locate*, then a
        request for each key. It fails only if the keys cannot be listed.

        `time_limit`: how long it may take in all (None or
        zero: an hour; negative: for as long as it takes). If the server has not
        ended its list by then, it fails; if it has, those left have their `error`
        (from 1.6.0 on)."""
        return now(read_inventory(Now(client), page_size, time_limit, self))

    async def inventory_async(
        self, pool: AsyncPool, page_size: int = 500, *, time_limit: timedelta | None = None
    ) -> Inventory:
        """`inventory` over the connections of `pool`, without blocking the event loop."""
        return await read_inventory(pool, page_size, time_limit, self)

    def inventory_steps(
        self, version: Version, page_size: int = 500, *, time_limit: timedelta | None = None
    ) -> Steps[Inventory]:
        """`inventory` a request at a time, which the program sends with a client of
        KMIP `version`. From 1.6.0 on."""
        return Steps(version, lambda by: read_inventory(by, page_size, time_limit, self))

    def close(self) -> None:
        """Frees it, once the calls in progress on it end; its listener is
        called no more. From inside its listener, `AgilityError` with
        `INVALID_ARGUMENT`."""
        self._listening.refuse_inside()
        if self._held.free("Guard"):
            self._listening.forget()
            self._store = None


def _verdict(verdict: int, reason: bytes | None, message: Callable[[], Item]) -> Verdict:
    """The verdict of the guard's: sent as written only when it says so (0),
    filled (2) with `message()`; any other is refused, one this package does
    not know too."""
    if verdict == 0:
        return Send()
    if verdict == 2:
        return Fill(message())
    if reason is not None:
        return Refuse(reason.decode("utf-8", "replace"))
    return Refuse(f"kmipkit-agility: a verdict this package does not know ({verdict})")


def _made(identifier: str | Id | None) -> str | Id:
    """The *Unique Identifier* of a key made, as the server wrote it; one that
    has no text is refused."""
    if identifier is None or not bare(identifier):
        raise AgilityError(
            INTERNAL,
            f"kmipkit-agility: the server named the key it made with {identifier}, "
            "which is no identifier",
        )
    return identifier
