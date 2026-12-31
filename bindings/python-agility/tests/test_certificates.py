"""The certificates of a server and their renewal, with the client of the
core's package and no guard, against a server that is an authority."""

from __future__ import annotations

import json
import signal
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from kmipkit import Client, Item, KmipError, RevocationReason
from kmipkit.constants import (
    CryptographicAlgorithm,
    KeyPurpose,
    Operation,
    RevocationReasonCode,
    State,
    Tag,
)

import kmipkit_agility as agility
from kmipkit_agility import (
    RENEWING_SUFFIX,
    AgilityError,
    CertificateInventory,
    InventoryCertificate,
    MadeUnder,
    Renewed,
    RotationProblemKind,
    Rules,
    RulesToday,
    certificates,
    inventory,
    renew_certificate,
)
from kmipkit_agility.renewal import _date

from .conftest import Server
from .test_agility import options
from .test_rotation import Between, by_hand, ctrl_c

__all__ = ["ctrl_c"]
MONTH = timedelta(days=30)


def connect(server: Server) -> Client:
    return Client(options(server, port=server.certificates()))


def named(client: Client, name: str) -> InventoryCertificate:
    (one,) = [one for one in certificates(client, MONTH).certificates if one.names == [name]]
    return one


def test_the_list_says_which_expire(server: Server) -> None:
    with connect(server) as client:
        found = certificates(client, MONTH, page_size=1)
        assert found.complete and len(found.certificates) == 3
        web = named(client, "web")
        assert web.expiring is True
        assert web.subject == "CN=web.example.com, O=Example"
        assert (web.issuer, web.serial_number) == ("CN=Fake authority", "1234")
        assert web.state is State.ACTIVE
        assert web.not_before is not None and web.not_after is not None
        now = datetime.now(UTC)
        assert web.not_before < now
        assert timedelta(days=9) < web.not_after - now < timedelta(days=11)
        assert web.public_key is not None
        assert (web.replaced_by, web.error) == (None, None)
        shop = named(client, "shop")
        assert shop.expiring is False
        assert shop.alternative_names == ["DNS:shop.example.com", "DNS:www.shop.example.com"]
        broken = named(client, "broken")
        assert broken.expiring is None and broken.not_after is None and broken.error
        with pytest.raises(ValueError, match="within is negative"):
            certificates(client, -MONTH)


def test_the_cbom_has_them_and_needs_no_policy(server: Server) -> None:
    with connect(server) as client:
        web = named(client, "web")
        assert web.signature_algorithm == "ecdsa-with-SHA256"
        assert (web.key_algorithm, web.key_length) == ("EC", 256)
        keys = inventory(client, page_size=1)
        assert keys.complete
        (key,) = [key for key in keys.keys if key.names == ["web-key"]]
        # The server does not say its algorithm: nor does the inventory.
        assert (key.state, key.quantum_safe, key.error) == (State.ACTIVE, None, None)
        assert key.made_under is MadeUnder.NOT_ASKED and key.today == RulesToday(Rules.NOT_ASKED)
        assert (key.policies, key.recipe, key.due) == ([], None, None)
        assert ",web-key,Active,,256,unknown,,,,,," in keys.csv()
        assert "kmipkit:rules-today" not in keys.cbom()

        found = certificates(client, timedelta())
        cbom = json.loads(keys.cbom(found))
        (its,) = [one for one in cbom["components"] if one["name"] == "web"]
        its = its["cryptoProperties"]["certificateProperties"]
        assert its["subjectName"] == "CN=web.example.com, O=Example"
        assert its["subjectPublicKeyRef"] == f"key:{web.public_key}"
        assert '"certificate"' not in keys.cbom()
        # Those there are now, and not those that were read.
        assert keys.cbom(CertificateInventory(found.certificates, True)) == keys.cbom(found)
        assert keys.cbom(CertificateInventory([], True)) == keys.cbom()


def test_the_same_key_and_a_new_one(server: Server) -> None:
    with connect(server) as client:
        old = named(client, "web").unique_identifier
        renewed = renew_certificate(client, old)
        assert renewed.problems == [] and renewed.created.names == ["web"]
        assert renewed.replaced.unique_identifier == old
        assert renewed.replaced.state is State.ACTIVE
        new = renewed.created.unique_identifier
        assert renewed.replaced.replaced_by == new
        assert renew_certificate(client, old).created.unique_identifier == new
        again = by_hand(agility.renew_certificate_steps(client.version, old), client)
        assert again.created.unique_identifier == new

        key = client.create_key_pair(
            CryptographicAlgorithm.EC, 256, KeyPurpose.SIGN
        ).public_key_unique_identifier
        # Without the O of the old one: it does not take the name.
        wrong = renew_certificate(
            client,
            new,
            public_key=str(key),
            offset=3600,
            attributes=[Item.text(Tag.CERTIFICATE_SUBJECT_CN, "web.example.com")],
        )
        assert wrong.problems[0].kind is RotationProblemKind.NOT_AS_REPLACED
        assert wrong.created.public_key == key
        assert wrong.created.names == ["web" + RENEWING_SUFFIX]
        assert wrong.replaced.names == ["web"]

        # Out of use, it replaces nothing: the old one warns again.
        reason = RevocationReason(RevocationReasonCode.SUPERSEDED)
        client.revoke(new, reason.to_item())
        listed = certificates(client, MONTH).certificates
        assert [one.expiring for one in listed if one.unique_identifier == old] == [True]
        with pytest.raises(AgilityError, match="Replacement Object Link") as error:
            renew_certificate(client, old)
        assert error.value.status == agility.REFUSED


def test_what_cannot_be_renewed(server: Server) -> None:
    with connect(server) as client:
        with pytest.raises(AgilityError) as error:
            renew_certificate(client, named(client, "broken").unique_identifier)
        assert error.value.status == agility.NOT_KNOWN
        web = named(client, "web").unique_identifier
        with pytest.raises(AgilityError) as error:
            renew_certificate(client, web, certificate_request=b"not a request")
        assert error.value.status == agility.REFUSED
        with pytest.raises(KmipError):
            renew_certificate(client, "no such one")


def test_what_stops_after_the_re_certify_loses_nothing(server: Server, ctrl_c: Any) -> None:
    with connect(server) as client:
        old = named(client, "web").unique_identifier

        def answered(payload: Item) -> Item:
            if through.sent[-1] == Operation.RE_CERTIFY:
                ctrl_c()
            return payload

        through: Any = Between(client, after=answered)
        with pytest.raises(KeyboardInterrupt) as interrupted:
            renew_certificate(through, old)
        renewed: Renewed = interrupted.value.renewed  # type: ignore[attr-defined]
        assert RotationProblemKind.UNREAD in [problem.kind for problem in renewed.problems]
        # Called again, it goes on with the same one.
        again = renew_certificate(client, old)
        assert again.created.unique_identifier == renewed.created.unique_identifier
        assert again.problems == []
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_a_renewal_that_is_stopped_has_one_problem(server: Server, ctrl_c: Any) -> None:
    """And not one for each thing that was not read: it asks for nothing more."""
    with connect(server) as client:
        old = named(client, "web").unique_identifier

        def answered(payload: Item) -> Item:
            if through.sent[-2:] == [Operation.RE_CERTIFY, Operation.GET_ATTRIBUTES]:
                ctrl_c()
            return payload

        through: Any = Between(client, after=answered)
        with pytest.raises(KeyboardInterrupt) as interrupted:
            renew_certificate(through, old)
        assert len(interrupted.value.renewed.problems) == 1  # type: ignore[attr-defined]


def test_a_date_python_does_not_have() -> None:
    year_0 = -62_167_219_200
    assert _date(year_0) == datetime.min.replace(tzinfo=UTC)
