"""The device only reviews structured voting authorizations."""

import struct

import pytest
from application_client.zcash_command_sender import CLA, Errors, InsType
from ragger.backend.interface import BackendInterface
from ragger.error import ExceptionRAPDU


@pytest.mark.parametrize(
    ("account", "randomizer", "fields"),
    [
        (1, 1, bytes(96)),
        (0, 0, bytes(96)),
        (0, 1, bytes(32)),  # A digest alone cannot request a signature.
        (0, 1, bytes(97)),
    ],
)
def test_invalid_vote(backend: BackendInterface, account: int, randomizer: int, fields: bytes) -> None:
    request = b"ZV01" + struct.pack("<II", 133, account) + randomizer.to_bytes(32, "little") + fields
    with pytest.raises(ExceptionRAPDU) as error:
        backend.exchange(CLA, InsType.DELEGATE_VOTE, 0, 0, request)
    assert error.value.status == Errors.SW_INVALID_TRANSACTION
