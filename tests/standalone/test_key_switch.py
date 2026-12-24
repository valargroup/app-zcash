"""The key switch command (INS_KEY_SWITCH in docs/APDU.md), as far as it goes with no proof app.

A whole key switch needs the "Hinoki binding" app beside this one, and Speculos stops at a call to an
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

MAGIC_AND_VERSION = b"HWKS\x05"
PAIR_REQUEST = MAGIC_AND_VERSION + b"\x01"
PAIR_RESPONSE = MAGIC_AND_VERSION + b"\x02"
KEY_SWITCH_REQUEST = MAGIC_AND_VERSION + b"\x03"
MAX_REQUEST_SIZE = 4608

# Account 0 of the emulator's seed, as the `orchard` crate derives it.
ORCHARD_FVK = bytes.fromhex(
    "e129bb7d06ed69a5ac01a664482ec9987fd19c40940bf76d98eb8b952974852949b0128d5072f9f92c7f7e8eb49a5434"
    "d2c04b67a30a55946d8322df3e484426f6151235e5897d34196943cb8f968312f1c8fba9ed82830b59f801b6de5da835"
)
COMMITMENT_TRAPDOOR = bytes.fromhex(
    "ec88c6a52bc3cf7c37ca39accff8837771ec975a732ff23b9c354f43d5c299f2"
)
BONSAI_PUBLIC_KEY = bytes.fromhex(
    "e1285de0110b5d9a762daf4c553608657f575fe8fc50a36cd9cdbaafcf280d32b0caed1a"
)


@pytest.fixture(name="with_proof_ram", autouse=True)
def with_proof_ram_fixture(request: pytest.FixtureRequest, device: Device) -> None:
    """Leaves out the models whose app refuses the command, but for the test of that."""
    if (device.type == DeviceType.NANOX) != ("nanox" in request.node.originalname):
        pytest.skip("not for this model")


def answer_pairing(scenario_navigator: NavigateWithScenario, approve: bool) -> None:
    """Answers the question that comes before anything is derived, comparing its screens."""
    navigator = scenario_navigator.navigator
    snapshots = f"key_switch_pairing_{'approve' if approve else 'reject'}"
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


def test_key_switch_pairing(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with backend.exchange_async(CLA, InsType.KEY_SWITCH, P1.P1_FIRST, LAST_PIECE, PAIR_REQUEST):
        answer_pairing(scenario_navigator, approve=True)
    response = backend.last_async_response
    assert response is not None
    assert response.data == PAIR_RESPONSE + ORCHARD_FVK + COMMITMENT_TRAPDOOR + BONSAI_PUBLIC_KEY


def test_key_switch_pairing_rejected(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with (
        pytest.raises(ExceptionRAPDU) as e,
        backend.exchange_async(CLA, InsType.KEY_SWITCH, P1.P1_FIRST, LAST_PIECE, PAIR_REQUEST),
    ):
        answer_pairing(scenario_navigator, approve=False)
    assert e.value.status == Errors.SW_DENY
    assert not e.value.data


@pytest.mark.parametrize(
    "request_bytes",
    [
        b"",
        MAGIC_AND_VERSION,
        b"HWKS\x04\x01",
        MAGIC_AND_VERSION + b"\x04",
        PAIR_REQUEST + b"\x00",
        KEY_SWITCH_REQUEST + (1).to_bytes(4, "little"),
    ],
    ids=["empty", "no_kind", "other_version", "unknown_kind", "trailing_byte", "cut_short"],
)
def test_key_switch_malformed(backend: BackendInterface, request_bytes: bytes) -> None:
    status = refusal(backend, P1.P1_FIRST, LAST_PIECE, request_bytes)
    assert status == Errors.SW_INVALID_TRANSACTION


def test_key_switch_pieces(backend: BackendInterface) -> None:
    # A next piece needs a first one, which a refused request takes with it.
    assert refusal(backend, P1.P1_NEXT, LAST_PIECE, PAIR_REQUEST) == Errors.SW_BAD_STATE
    piece = bytes(255)
    backend.exchange(CLA, InsType.KEY_SWITCH, P1.P1_FIRST, MORE_PIECES, piece)
    for _ in range(MAX_REQUEST_SIZE // len(piece) - 1):
        backend.exchange(CLA, InsType.KEY_SWITCH, P1.P1_NEXT, MORE_PIECES, piece)
    assert refusal(backend, P1.P1_NEXT, MORE_PIECES, piece) == Errors.SW_INVALID_TRANSACTION
    assert refusal(backend, P1.P1_NEXT, LAST_PIECE, piece) == Errors.SW_BAD_STATE


# A Nano X has too little RAM for the proof, so it refuses the command before it reads the request.
def test_key_switch_refused_on_nanox(backend: BackendInterface) -> None:
    assert refusal(backend, P1.P1_FIRST, LAST_PIECE, PAIR_REQUEST) == Errors.SW_INS_NOT_SUPPORTED
