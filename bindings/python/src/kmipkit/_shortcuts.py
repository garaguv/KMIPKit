"""What the shortcuts of the Rust client fill, for the generated methods of
`operations.py` (docs/shortcuts.md and docs/python/shortcuts.md in the
repository).

`client.create_aes_key(256, KeyPurpose.ENCRYPT, name="k")` is Rust's
`client.create_aes_key(256, KeyPurpose::Encrypt)?.name("k")`: a *Create* of a
*Symmetric Key* whose attributes are, in this order, *Cryptographic
Algorithm*, *Cryptographic Length*, *Cryptographic Usage Mask*, *Name*, and
then those of the `attributes` given. The methods call these functions to
build the fields of their request; nothing here sends anything.
"""

from __future__ import annotations

from collections.abc import Sequence
from ctypes import byref, c_int32, c_uint32, c_void_p
from typing import TYPE_CHECKING, Any

from . import _convert, _library
from ._core import Bytes, DataSource, Id
from ._values import flag, number
from .attributes import Attributes
from .constants import CertificateRequestType, DerivationMethod, KeyWrapType, ObjectType, Tag
from .errors import check
from .item import Item, _new_buffer, _take_buffer

if TYPE_CHECKING:
    from ._convert import Structure


def _lib() -> Any:
    return _library.lib()


def attributes(
    given: Attributes | None,
    *,
    name: str | None = None,
    usage: int | None = None,
    active: bool = False,
    made: Attributes | None = None,
) -> Attributes | None:
    """The attributes of a request: those of `made`, if there is one, and those
    the shortcut adds, first, then a copy of `given`. `given` itself, unchanged,
    if the shortcut adds none."""
    active = flag(active, "active")
    if (name, usage, made) == (None,) * 3 and not active:
        return given
    if given is not None and not isinstance(given, Attributes):
        raise TypeError(f"attributes are Attributes, not {type(given).__name__}")
    made = Attributes() if made is None else made
    # An object has only one of these: that of `given` is the last one said.
    of_program = given is not None and Tag.CRYPTOGRAPHIC_USAGE_MASK in given
    if of_program or usage is not None:
        made = Attributes(*(each for each in made if each.tag != Tag.CRYPTOGRAPHIC_USAGE_MASK))
    if of_program:
        usage = None
    if given is not None and Tag.ACTIVATION_DATE in given:
        active = False
    if name is not None:
        made.add_name(name)
    if usage is not None:
        made.add_usage(usage)
    if active:
        made.add_active()
    if given is not None:
        made._add_copies(given)
    return made


#: The function of the library that fills the attributes of each kind.
_KINDS = {
    "aes_key": "kmip_create_request_set_aes_key",
    "symmetric_key": "kmip_create_request_set_symmetric_key",
    "hmac_key": "kmip_create_request_set_hmac_key",
    "rsa": "kmip_create_key_pair_request_set_rsa",
    "ec": "kmip_create_key_pair_request_set_ec",
    "algorithm": "kmip_create_key_pair_request_set_algorithm",
    "algorithm_of": "kmip_create_key_pair_request_set_algorithm_of",
}


def key(
    kind: str,
    values: tuple[int, ...],
    given: Attributes | None,
    *,
    name: str | None,
    usage: int | None,
    active: bool,
) -> Attributes | None:
    """The attributes of a new key of a kind, which the library fills
    (`_KINDS`), with the rest as `attributes` adds it."""
    made, error = Attributes(), c_void_p()
    call = getattr(_lib(), _KINDS[kind])
    check(call(None, made._handle, *_numbers(call, 2, values), byref(error)), error)
    return attributes(given, name=name, usage=usage, active=active, made=made)


def pair(
    kind: str,
    values: tuple[int, ...],
    which: int,
    given: Attributes | None,
    *,
    name: str | None = None,
    usage: int | None = None,
    active: bool = False,
    common: Attributes | None = None,
) -> Attributes | None:
    """The same of a new pair of a kind:
    one of its three lists, the common one (0), that of the private key (1) or
    that of the public one (2). A usage in `common`, those of both keys, takes the
    place of that of the purpose, which would win over it."""
    lists, error = [Attributes() for _ in range(3)], c_void_p()
    call = getattr(_lib(), _KINDS[kind])
    handles = [each._handle for each in lists]
    check(call(None, *handles, *_numbers(call, 4, values), byref(error)), error)
    made = lists[which]
    if common is not None and Tag.CRYPTOGRAPHIC_USAGE_MASK in common:
        made = Attributes(*(each for each in made if each.tag != Tag.CRYPTOGRAPHIC_USAGE_MASK))
    return attributes(given, name=name, usage=usage, active=active, made=made) or None


#: The function of the library that reads what each registers.
_FILES = {
    "register_symmetric_key": "kmip_register_request_set_symmetric_key",
    "register_private_key": "kmip_register_request_set_private_key",
    "register_public_key": "kmip_register_request_set_public_key",
    "register_certificate": "kmip_register_request_set_certificate",
    "register_private_key_seed": "kmip_register_request_set_private_key_seed",
}


def registered(
    kind: str,
    values: tuple[Any, ...],
    given: Attributes | None,
    *,
    name: str | None,
    active: bool,
    passphrase: str | None = None,
) -> dict[str, Any]:
    """The fields of a *Register* of what a file has, which the library reads:
    `values` are its algorithm, if it is a symmetric key, its bytes, and what it
    is for."""
    *algorithm, data, usage = values
    made, error, item, keep = Attributes(), c_void_p(), c_void_p(), _convert.Keep()
    last: list[Any] = [c_uint32(number(usage, c_uint32, "the usage"))]
    call = getattr(_lib(), _FILES[kind])
    what = "a certificate" if kind == "register_certificate" else "a key"
    try:
        if kind == "register_private_key":
            secret = None if passphrase is None else keep.secret_text(passphrase, "the passphrase")
            last.append(secret)
        file = keep.data(data, True, what)
        first = [made._handle, byref(item), *_numbers(call, 3, tuple(algorithm))]
        check(call(None, *first, file.data, file.len, *last, byref(error)), error)
    finally:
        keep.wipe()
    stored = Item._own(item.value)
    return {
        "object_type": stored.object_type(),
        "attributes": attributes(given, name=name, active=active, made=made),
        "object": stored,
    }


def derived(
    kind: str,
    values: tuple[str | Id, int, int, Bytes, Bytes | int | None, int | None],
    given: Attributes | None,
    *,
    name: str | None,
    active: bool,
) -> dict[str, Any]:
    """The fields of a *Derive Key*, which the library makes: `values` are the object to
    derive from, the length, the purpose, the salt, the information (`hkdf`) or the
    iterations (`pbkdf2`), and the hash."""
    key, length, purpose, salt, more, hash_ = values
    if key is None:
        raise TypeError("what a key is derived from is a str or an Id, not None")
    made, error, item, keep = Attributes(), c_void_p(), c_void_p(), _convert.Keep()
    first = [
        None,
        made._handle,
        byref(item),
        None,
        *_numbers(_lib().kmip_derive_key_request_set_aes_hkdf, 4, (length, purpose)),
    ]
    salted = keep.data(salt, False, "the salt")
    first += [salted.data, salted.len]
    if kind == "hkdf":
        assert not isinstance(more, int)
        info = keep.data(b"" if more is None else more, False, "the information")
        first += [info.data, info.len]
        call, method = _lib().kmip_derive_key_request_set_aes_hkdf, DerivationMethod.HKDF
    else:
        assert more is None or isinstance(more, int)
        # What is not given is 0 in C, and a 0 that is given is too few.
        rounds = 0 if more is None else more or -1
        first.append(number(rounds, c_int32, "the iterations"))
        call, method = _lib().kmip_derive_key_request_set_aes_pbkdf2, DerivationMethod.PBKDF2
    of = c_uint32(0 if hash_ is None else number(hash_, c_uint32, "the hash"))
    check(call(*first, of, byref(error)), error)
    return {
        "object_type": ObjectType.SYMMETRIC_KEY,
        "unique_identifiers": [key],
        "derivation_method": method,
        "derivation_parameters": Item._own(item.value),
        "attributes": attributes(given, name=name, active=active, made=made),
    }


def mode_of(how: int | None) -> c_uint32:
    """The number of a `WrapMode`: 0, with padding, if it is not said."""
    return c_uint32(0 if how is None else number(how, c_uint32, "how it is wrapped"))


def wrapped(
    values: tuple[int, int, Bytes, str | Id, int, int | None],
    given: Attributes | None,
    *,
    name: str | None,
    active: bool,
) -> dict[str, Any]:
    """The fields of a *Register* of a key that came wrapped, which the library makes:
    `values` are its algorithm, its length, its bytes, the wrapping key, what it is for
    and how it was wrapped."""
    algorithm, length, data, wrapping_key, usage, how = values
    made, error, item, keep = Attributes(), c_void_p(), c_void_p(), _convert.Keep()
    key = keep.data(data, False, "the wrapped key")
    call = _lib().kmip_register_request_set_wrapped_key
    status = call(
        None,
        made._handle,
        byref(item),
        *_numbers(call, 3, (algorithm, length)),
        key.data,
        key.len,
        _convert.id_pointer(wrapping_key, "the wrapping key"),
        c_uint32(number(usage, c_uint32, "the usage")),
        mode_of(how),
        byref(error),
    )
    check(status, error)
    stored = Item._own(item.value)
    return {
        "object_type": stored.object_type(),
        "attributes": attributes(given, name=name, active=active, made=made),
        "object": stored,
    }


def imported(
    identifier: str | Id,
    values: tuple[int, int, Bytes, str | Id, int, int | None],
    given: Attributes | None,
    *,
    name: str | None,
    active: bool,
) -> dict[str, Any]:
    """The fields of the *Import* of the same key, with its identifier."""
    if identifier is None:
        raise TypeError("the identifier of an imported key is a str or an Id, not None")
    fields = wrapped(values, given, name=name, active=active)
    # The server unwraps it before it stores it, so that it can be used there.
    return {
        "unique_identifier": identifier,
        "key_wrap_type": KeyWrapType.NOT_WRAPPED,
        **fields,
    }


def imported_seed(
    identifier: str | Id,
    values: tuple[int, Bytes, int],
    given: Attributes | None,
    *,
    name: str | None,
    active: bool,
) -> dict[str, Any]:
    """The fields of the *Import* of a private key by its seed, with its identifier."""
    if identifier is None:
        raise TypeError("the identifier of an imported key is a str or an Id, not None")
    fields = registered("register_private_key_seed", values, given, name=name, active=active)
    return {"unique_identifier": identifier, **fields}


def csr(data: Bytes, given: Attributes | None, *, name: str | None) -> dict[str, Any]:
    """The fields of the *Certify* of a certificate request, which the library reads."""
    out, error, keep = _new_buffer(), c_void_p(), _convert.Keep()
    file = keep.data(data, False, "a certificate request")
    call = _lib().kmip_certify_request_set_csr
    check(call(None, byref(out), file.data, file.len, byref(error)), error)
    return {
        "certificate_request_type": CertificateRequestType.PKCS_10,
        "certificate_request_value": _take_buffer(out),
        "attributes": attributes(given, name=name),
    }


def _numbers(call: Any, at: int, values: tuple[int, ...]) -> list[int]:
    """`values` as the arguments of `call` from `at` on: a length is an int32_t, and an
    enumeration, which may be of a vendor, a uint32_t."""
    types = call.argtypes[at:]
    return [
        number(value, ctype, "a length or an enumeration")
        for value, ctype in zip(values, types, strict=False)
    ]


def given(identifier: str | Id | None, instead: object = None) -> str | Id | None:
    """The identifier a shortcut was given. Without one a server takes the
    object an earlier request of the batch left, which has to be asked for.
    `instead` is what the call may give in its place."""
    if identifier is None and instead is None:
        raise TypeError(
            "the identifier is None: for the object of an earlier request of the batch, "
            "write Id.placeholder()"
        )
    return identifier


def given_data(data: Bytes | DataSource | None, *instead: object) -> Bytes | DataSource | None:
    """The data a shortcut was given; without it, the call has to say why: a
    digest in its place, or a part of a longer operation."""
    if data is None and all(other is None for other in instead):
        raise TypeError(
            "the data is None: for none, write b''; None is for a call with a digest or with "
            "a part of a longer operation (final_indicator)"
        )
    return data


def name_of(name: tuple[str, str] | None, key: int) -> str | None:
    """The name of one key of a pair (0: the private key, 1: the public key)
    from `name=(private, public)`, Rust's `.name(private, public)`."""
    if name is None:
        return None
    if not isinstance(name, tuple) or len(name) != 2:
        raise TypeError(
            "a key pair is two objects, and in KMIP a name is of one only: give a tuple "
            f'(private, public), not {type(name).__name__}: name=("signing", "verifying")'
        )
    return name[key]


def usage_of(usage: tuple[int, int] | None, key: int) -> int | None:
    """The usage mask of one key of a pair (0: the private key, 1: the
    public key) from `usage=(private, public)`, Rust's `.usage(private,
    public)`."""
    if usage is None:
        return None
    if not isinstance(usage, tuple) or len(usage) != 2:
        raise TypeError(
            "the usage of a key pair is a tuple (private, public), "
            f"not {type(usage).__name__}: usage=(CryptographicUsageMask.SIGN, "
            "CryptographicUsageMask.VERIFY)"
        )
    return usage[key]


def object_type(given: int, object: Item | Structure | None) -> int:
    """The *Object Type* of *Register*: `given`, or if it is 0 that of the
    managed object `object` (a *Symmetric Key* is of type *Symmetric Key*),
    as Rust's `client.register(object)` reads it."""
    object = _convert.as_items(object)
    if given or not isinstance(object, Item):
        return given
    found = object.object_type()
    if found is None:
        raise ValueError(
            f"{object!r} is not a managed object (a Symmetric Key, a Certificate...): "
            "give its object_type"
        )
    return found


def reference(attribute: Item | int | tuple[str, str] | None) -> Item | None:
    """An *Attribute Reference*: `attribute` itself if it is an item, or, if
    it is a tag (`Tag.STATE`), the reference to the attribute of that tag, a
    standard one or one with a tag of a vendor. The name of a vendor
    attribute, `("example", "tier")`, is the reference to that one."""
    if attribute is None or isinstance(attribute, Item):
        return attribute
    return Item.attribute_reference(attribute)


def references(
    attributes: Sequence[Item | int | tuple[str, str]] | None,
) -> list[Item] | None:
    """The *Attribute Reference* of each of `attributes`, as `reference`."""
    if attributes is None:
        return None
    found = []
    for attribute in attributes:
        made = reference(attribute)
        if made is None:
            raise TypeError("an attribute reference is an Item, a tag or a pair, not None")
        found.append(made)
    return found
