"""Input checks in the test client's transaction and response helpers.

Host-only, no device involved. The suite only ever hands these helpers well-formed fixtures and
genuine device responses, so a device test cannot reach the malformed inputs covered here: each one
must be refused with an error rather than crash, hang, or be accepted.
"""

import pytest
from application_client.zcash_command_sender import ZcashCommandSender
from ragger.backend.interface import RAPDU

SW_OK = 0x9000


class StubBackend:
    """Accepts every APDU, and records them."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    def exchange(self, **kwargs) -> RAPDU:
        self.sent.append(kwargs)
        return RAPDU(SW_OK, b"")


def test_legacy_outputs_without_any_transparent_output_are_refused_before_sending():
    backend = StubBackend()
    client = ZcashCommandSender(backend)  # type: ignore[arg-type]
    client.tx_chunks = {"outputs": []}

    with pytest.raises(ValueError, match="at least one transparent output"):
        client._hash_input_finalize_outputs()  # pylint: disable=protected-access

    assert not backend.sent
