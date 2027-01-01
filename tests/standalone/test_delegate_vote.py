"""Malformed or substituted voting inputs must fail before approval."""

import pytest
from application_client.zcash_command_sender import CLA, Errors, InsType
from ragger.backend.interface import BackendInterface
from ragger.error import ExceptionRAPDU


@pytest.mark.parametrize("request_body", [bytes(32), b"ZVT1" + bytes(1112), b"ZVT1" + bytes(1114)])
def test_vote_requires_complete_request(backend: BackendInterface, request_body: bytes) -> None:
    with pytest.raises(ExceptionRAPDU) as error:
        for offset in range(0, len(request_body), 220):
            part = request_body[offset : offset + 220]
            last = offset + len(part) == len(request_body)
            backend.exchange(CLA, InsType.DELEGATE_VOTE, 0x80 if offset else 0, int(last), part)
    assert error.value.status == Errors.SW_INVALID_TRANSACTION


def test_vote_requires_first_chunk(backend: BackendInterface) -> None:
    with pytest.raises(ExceptionRAPDU) as error:
        backend.exchange(CLA, InsType.DELEGATE_VOTE, 0x80, 1, bytes(32))
    assert error.value.status == Errors.SW_INVALID_TRANSACTION
