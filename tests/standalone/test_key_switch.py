"""The key switch command (INS_KEY_SWITCH in docs/APDU.md), as far as it goes with no proof app.

A whole key switch needs the "Zcash Prover" app beside this one, and Speculos stops at a call to an
app that it was not given. `hinoki-binding/host/speculos.sh` runs both, with key switches that this app
has to refuse.
"""

import pytest
from application_client.zcash_command_sender import CLA, P1, Errors, InsType
from ledgered.devices import Device, DeviceType
from ragger.backend.interface import BackendInterface
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavigateWithScenario, NavInsID

MORE_PIECES = 0x00
LAST_PIECE = 0x01

PREPARE_REQUEST = b"\x00"
MAX_REQUEST_SIZE = 4561

# Account 0 of the emulator's seed, as the `orchard` crate derives it.
TRAPDOOR_SECRET = bytes.fromhex(
    "ec88c6a52bc3cf7c37ca39accff8837771ec975a732ff23b9c354f43d5c299f2"
)
BONSAI_PUBLIC_KEY = bytes.fromhex(
    "e1285de0110b5d9a762daf4c553608657f57d8e34a5bf6ce3a8df2f80270def8f9fa459c"
)


@pytest.fixture(name="with_proof_ram", autouse=True)
def with_proof_ram_fixture(request: pytest.FixtureRequest, device: Device) -> None:
    """Leaves out the models whose app refuses the command, but for the test of that."""
    if (device.type == DeviceType.NANOX) != ("nanox" in request.node.originalname):
        pytest.skip("not for this model")


def answer_prepare(scenario_navigator: NavigateWithScenario, approve: bool) -> None:
    """Answers the question that comes before anything is derived, comparing its screens."""
    navigator = scenario_navigator.navigator
    snapshots = f"key_switch_prepare_{'approve' if approve else 'reject'}"
    if scenario_navigator.device.touchable:
        navigator.navigate_and_compare(
            path=scenario_navigator.screenshot_path,
            test_case_name=snapshots,
            instructions=[NavInsID.USE_CASE_CHOICE_CONFIRM if approve else NavInsID.USE_CASE_CHOICE_REJECT],
            screen_change_after_last_instruction=False,
        )
        return
    navigator.navigate_until_text_and_compare(
        navigate_instruction=NavInsID.RIGHT_CLICK,
        validation_instructions=[NavInsID.BOTH_CLICK],
        text="^Share$" if approve else "^Reject$",
        path=scenario_navigator.screenshot_path,
        test_case_name=snapshots,
        screen_change_after_last_instruction=False,
    )


def refusal(backend: BackendInterface, p1: int, p2: int, data: bytes) -> int:
    """The status that one piece of a request is refused with."""
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(CLA, InsType.KEY_SWITCH, p1, p2, data)
    return e.value.status


def test_key_switch_prepare(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with backend.exchange_async(CLA, InsType.KEY_SWITCH, P1.P1_FIRST, LAST_PIECE, PREPARE_REQUEST):
        answer_prepare(scenario_navigator, approve=True)
    response = backend.last_async_response
    assert response is not None
    assert response.data == TRAPDOOR_SECRET + BONSAI_PUBLIC_KEY


def test_key_switch_prepare_rejected(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with (
        pytest.raises(ExceptionRAPDU) as e,
        backend.exchange_async(CLA, InsType.KEY_SWITCH, P1.P1_FIRST, LAST_PIECE, PREPARE_REQUEST),
    ):
        answer_prepare(scenario_navigator, approve=False)
    assert e.value.status == Errors.SW_DENY
    assert not e.value.data


@pytest.mark.parametrize(
    "request_bytes",
    [b"", b"\x02", PREPARE_REQUEST + b"\x00"],
    ids=["empty", "unknown_kind", "trailing_byte"],
)
def test_key_switch_malformed(backend: BackendInterface, request_bytes: bytes) -> None:
    status = refusal(backend, P1.P1_FIRST, LAST_PIECE, request_bytes)
    assert status == Errors.SW_INVALID_TRANSACTION


def test_key_switch_pieces(backend: BackendInterface) -> None:
    # A next piece needs a first one, which a refused request takes with it.
    assert refusal(backend, P1.P1_NEXT, LAST_PIECE, PREPARE_REQUEST) == Errors.SW_BAD_STATE
    piece = bytes(255)
    backend.exchange(CLA, InsType.KEY_SWITCH, P1.P1_FIRST, MORE_PIECES, piece)
    for _ in range(MAX_REQUEST_SIZE // len(piece) - 1):
        backend.exchange(CLA, InsType.KEY_SWITCH, P1.P1_NEXT, MORE_PIECES, piece)
    assert refusal(backend, P1.P1_NEXT, MORE_PIECES, piece) == Errors.SW_INVALID_TRANSACTION
    assert refusal(backend, P1.P1_NEXT, LAST_PIECE, piece) == Errors.SW_BAD_STATE


# A Nano X has too little RAM for the proof, so it refuses the command before it reads the request.
def test_key_switch_refused_on_nanox(backend: BackendInterface) -> None:
    assert refusal(backend, P1.P1_FIRST, LAST_PIECE, PREPARE_REQUEST) == Errors.SW_INS_NOT_SUPPORTED
