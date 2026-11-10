"""Input checks in the test client's transaction and response helpers.

Host-only, no device involved. The suite only ever hands these helpers well-formed fixtures and
genuine device responses, so a device test cannot reach the malformed inputs covered here: each one
must be refused with an error rather than crash, hang, or be accepted.
"""

import pytest
from application_client.zcash_command_sender import ZcashCommandSender
from application_client.zcash_transaction import (
    convert_raw_tx_v5_orchard_to_app_format,
    split_tx_to_chunks,
    split_tx_v5_for_hash_input,
)
from application_client.zcash_utils import write_varint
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


# Header fields are not read by the chunkers past their fixed size, so zeroes stand in for them.
V5_HEADER = bytes(4 * 5)
HUGE_COUNT = 2**63


def _declaring(*counts: int) -> bytes:
    """A truncated transaction: the header, then only the counts, with nothing behind them."""
    return V5_HEADER + b"".join(write_varint(count) for count in counts)


CHUNKERS = [
    pytest.param(split_tx_to_chunks, id="split_tx_to_chunks"),
    pytest.param(split_tx_v5_for_hash_input, id="split_tx_v5_for_hash_input"),
    pytest.param(lambda buf: convert_raw_tx_v5_orchard_to_app_format(buf, b""), id="convert_raw_tx_v5"),
]


@pytest.mark.parametrize("chunker", CHUNKERS)
@pytest.mark.parametrize(
    "counts, what",
    [
        pytest.param((HUGE_COUNT,), "transparent inputs", id="inputs"),
        pytest.param((0, HUGE_COUNT), "transparent outputs", id="outputs"),
        pytest.param((0, 0, 0, 0, HUGE_COUNT), "actions", id="orchard_actions"),
        # One action declared, not one action's worth of bytes present.
        pytest.param((0, 0, 0, 0, 1), "actions", id="one_missing_action"),
    ],
)
def test_chunkers_refuse_counts_the_buffer_cannot_hold(chunker, counts, what):
    with pytest.raises(ValueError, match=what):
        chunker(_declaring(*counts))


@pytest.mark.parametrize("chunker", CHUNKERS)
def test_chunkers_refuse_a_script_longer_than_the_buffer(chunker):
    one_input_with_long_script = V5_HEADER + write_varint(1) + bytes(32 + 4) + write_varint(10_000) + bytes(4 + 1)

    with pytest.raises(ValueError, match="scriptSig"):
        chunker(one_input_with_long_script)


@pytest.mark.parametrize(
    "actions",
    [pytest.param(0, id="no_action"), pytest.param(1, id="one_action")],
)
def test_orchard_conversion_refuses_a_bundle_cut_before_its_digest_fields(actions):
    # Explicit checks rather than asserts: these must hold under `python -O` too.
    cut_after_actions = _declaring(0, 0, 0, 0, actions) + bytes(actions * (32 * 5 + 580 + 80))

    with pytest.raises(ValueError, match="Missing Orchard flags"):
        convert_raw_tx_v5_orchard_to_app_format(cut_after_actions, b"")
