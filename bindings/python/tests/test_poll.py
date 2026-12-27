"""The answer of *Poll*, read as the response of the operation polled."""

from __future__ import annotations

import pytest

from kmipkit import Item
from kmipkit.constants import ObjectType, Tag, Version
from kmipkit.errors import InvalidArgument
from kmipkit.operations import CreateResponse, DestroyResponse, PollResponse

VENDOR = 0x540001


def test_the_answer_of_poll_is_the_response_of_the_operation_polled() -> None:
    polled = PollResponse(
        fields=(
            Item.text(Tag.UNIQUE_IDENTIFIER, "made-1"),
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
        ),
        extensions=(Item.integer(VENDOR, 7),),
        unread_attributes=(Item.integer(Tag.STATE, 1),),
        raw_ttlv=b"\x01\x02",
    )
    created = CreateResponse.from_poll(polled)
    assert type(created) is CreateResponse
    assert created.unique_identifier == "made-1"
    assert [item.tag for item in created.extensions] == [VENDOR]
    assert [item.tag for item in created.unread_attributes] == [Tag.STATE]
    assert (created.raw_ttlv, created.raw_json) == (b"\x01\x02", None)
    with pytest.raises(InvalidArgument, match="Object Type"):
        DestroyResponse.from_poll(polled)
    # KMIP 3.0 writes an identifier in another way.
    assert CreateResponse.from_poll(polled, Version.V2_1) == created
    with pytest.raises(InvalidArgument):
        CreateResponse.from_poll(polled, version=Version.V3_0)
    with pytest.raises(TypeError):
        CreateResponse.from_poll(created)  # type: ignore[arg-type]
