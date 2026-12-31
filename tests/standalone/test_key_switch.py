"""The key switch command (INS_KEY_SWITCH in docs/APDU.md), as far as it goes with no proof app, the
payments that it approves, which need none, and the address that both lead to.

A whole key switch needs the "Zcash Prover" app beside this one, and Speculos stops at a call to an
app that it was not given. `hinoki-binding/host/speculos.sh` runs both, with key switches that this app
has to refuse, and payments that a demo chain accepts.
"""

import hashlib
import struct
from contextlib import AbstractContextManager

import pytest
from application_client.pczt import user_address_extension
from application_client.zcash_command_sender import (
    CLA,
    P1,
    Errors,
    GetShieldedAddressMode,
    InsType,
    ZcashCommandSender,
)
from application_client.zcash_response_unpacker import unpack_len_prefixed_utf8_response
from ledgered.devices import Device, DeviceType
from ragger.backend.interface import BackendInterface
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavigateWithScenario, NavInsID
from ragger.navigator.navigation_scenario import NavigationScenarioData, UseCase

from .test_pczt_user_address import SHIELDED_ITEMS, VECTOR_ORCHARD
from .unverified_address_consent import unverified_address_consent

MORE_PIECES = 0x00
LAST_PIECE = 0x01
NEXT_SIGNATURE_PART = 0x02

PREPARE_REQUEST, PAYMENT_REQUEST, KEY_SWITCH_REQUEST = b"\x00", b"\x01", b"\x03"
MAX_REQUEST_SIZE = 5085

# Account 0 of the emulator's seed, as the `orchard` crate derives it.
TRAPDOOR_SECRET = bytes.fromhex(
    "ec88c6a52bc3cf7c37ca39accff8837771ec975a732ff23b9c354f43d5c299f2"
)
BONSAI_PUBLIC_KEY = bytes.fromhex(
    "e1285de0110b5d9a762daf4c553608657f57d8e34a5bf6ce3a8df2f80270def8f9fa459c"
)

# The first address of that account that commits to the Bonsai key.
OWN_ADDRESS = bytes.fromhex(
    "8fcbe37e39d1c2c07a5716d9680dd3c904b34949b7ef3a87f5c09d04f2b6389f59a2e7b90c377d3fc76492"
)
# As `zcash_address` writes it.
OWN_UNIFIED_ADDRESS = (
    "u17ems9g2apgs95gw5gsqvp6uhs7pq9nmu2k54e7wy8e0k6djeh0jmmmxnvhfy5s8zktdaqsw394r3weyvcds67a34scuw0nvx2sepe2wd"
)
# What the key switch demo's own code has for `payment` with `MEMO`, which `orchard` encrypts: the
# SigHash, and what `zpq-blake2-144` signs it and its two inputs with. Then for `largest_payment`.
MEMO = b"Thanks for lunch"
PAYMENT_SIGHASH = bytes.fromhex("4af2ba80286e5d5958168e14bb606dba255905b2e87e269904da7c50c2e7acf7")
LARGEST_PAYMENT_SIGHASH = bytes.fromhex("239a3f0edf9a44a4a6aa3ac99a8b2fb8f10c7681a715ad60d6932987d469332d")
SIGNATURE_SIZE = 8954
SIGNING = "Signing the payment"
SIGNATURE_SHA256 = "7f132f63d60b2e621496482de01958809514c3bc5748f90f9f6a824cee36b988"


def request(joinsplits: list[tuple[list[bytes], list[bytes]]]) -> bytes:
    """A payment of the given inputs and outputs, which expires at height 1000."""
    encoded = [PAYMENT_REQUEST, struct.pack("<IB", 1000, len(joinsplits))]
    for inputs, outputs in joinsplits:
        encoded += [bytes([len(inputs), len(outputs)]), *inputs, *outputs]
    return b"".join(encoded)


def own_note(value: int, rho: int) -> bytes:
    """An input: a note of the account's."""
    return OWN_ADDRESS + struct.pack("<Q", value) + bytes([rho]) * 32 + bytes([rho + 1]) * 32


def output(
    address: bytes, value: int, rseed: int, payload_hash: int, extensions: bytes = b"", memo: bytes = b""
) -> bytes:
    """An output, with the other receivers of the address that the user entered in `extensions`."""
    note = address + struct.pack("<Q", value) + bytes([rseed]) * 32 + bytes([payload_hash]) * 32
    return note + bytes([len(extensions)]) + extensions + struct.pack("<H", len(memo)) + memo


def payment(extensions: bytes, memo: bytes) -> bytes:
    """2.5 ZEC to someone else and 0.49936 ZEC to the account's own address, for a fee of 0.00064 ZEC."""
    inputs = [own_note(200_000_000, 1), own_note(100_000_000, 3)]
    payee = output(VECTOR_ORCHARD, 250_000_000, 5, 7, extensions, memo)
    return request([(inputs, [payee, output(OWN_ADDRESS, 49_936_000, 6, 8)])])


def largest_payment() -> bytes:
    """Fifteen notes of 1 ZEC in three JoinSplits: 1 ZEC to someone else four times and only a memo, which
    is no text, once, and what the fee of 0.0024 ZEC leaves to the account's own address."""
    inputs = [[own_note(100_000_000, 16 + 2 * (5 * i + j)) for j in range(5)] for i in range(3)]
    extensions = user_address_extension(SHIELDED_ITEMS)
    payees = [output(VECTOR_ORCHARD, 100_000_000, 64 + i, 96 + i, extensions) for i in range(5)]
    payees[1] = output(VECTOR_ORCHARD, 0, 65, 97, extensions, b"\xff\x01\x02\x03")
    own = [output(OWN_ADDRESS, 0 if i else 1_099_760_000, 69 + i, 101 + i) for i in range(10)]
    return request([(inputs[0], payees), (inputs[1], own[:5]), (inputs[2], own[5:])])


@pytest.fixture(name="with_proof_ram", autouse=True)
def with_proof_ram_fixture(request: pytest.FixtureRequest, device: Device) -> None:
    """Leaves out the models whose app refuses the command, but for the test of that."""
    if (device.type == DeviceType.NANOX) != ("nanox" in request.node.originalname):
        pytest.skip("not for this model")


def answer_question(scenario_navigator: NavigateWithScenario, name: str, yes: str, approve: bool) -> None:
    """Answers the question that comes before anything is derived, comparing its screens."""
    navigator = scenario_navigator.navigator
    snapshots = f"{name}_{'approve' if approve else 'reject'}"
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
        text=f"^{yes}$" if approve else "^Reject$",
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
        answer_question(scenario_navigator, "key_switch_prepare", "Share", approve=True)
    response = backend.last_async_response
    assert response is not None
    assert response.data == TRAPDOOR_SECRET + BONSAI_PUBLIC_KEY


def test_key_switch_prepare_rejected(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with (
        pytest.raises(ExceptionRAPDU) as e,
        backend.exchange_async(CLA, InsType.KEY_SWITCH, P1.P1_FIRST, LAST_PIECE, PREPARE_REQUEST),
    ):
        answer_question(scenario_navigator, "key_switch_prepare", "Share", approve=False)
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


def send_payment(backend: BackendInterface, payment_request: bytes) -> AbstractContextManager[None]:
    """Sends the payment, whose last piece the app answers once the user did."""
    pieces = [payment_request[at : at + 255] for at in range(0, len(payment_request), 255)]
    for i, piece in enumerate(pieces[:-1]):
        backend.exchange(CLA, InsType.KEY_SWITCH, P1.P1_NEXT if i else P1.P1_FIRST, MORE_PIECES, piece)
    return backend.exchange_async(CLA, InsType.KEY_SWITCH, P1.P1_NEXT, LAST_PIECE, pieces[-1])


def approve_payment(
    backend: BackendInterface, scenario_navigator: NavigateWithScenario, payment_request: bytes, name: str
) -> bytes:
    """Approves the payment, whose review has each payee's whole address, comparing its screens. Returns
    the SigHash that the app approved."""
    with send_payment(backend, payment_request):
        answer_question(scenario_navigator, "payment_check", "Check", approve=True)
        # The app first works out its Bonsai key.
        backend.wait_for_text_on_screen("Review", timeout=60)
        scenario = NavigationScenarioData(
            scenario_navigator.device, backend, UseCase.TX_REVIEW, True, post_validation_spinner=SIGNING
        )
        scenario_navigator.navigator.navigate_until_text_and_compare(
            navigate_instruction=scenario.navigation,
            validation_instructions=scenario.validation,
            text=scenario.pattern,
            path=scenario_navigator.screenshot_path,
            test_case_name=name,
            screen_change_before_first_instruction=False,
            screen_change_after_last_instruction=False,
        )
        backend.wait_for_text_on_screen(SIGNING)
    response = backend.last_async_response
    assert response is not None
    return response.data


def test_payment(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    request_with_address = payment(user_address_extension(SHIELDED_ITEMS), MEMO)
    sighash = approve_payment(backend, scenario_navigator, request_with_address, "payment_approve")
    assert sighash == PAYMENT_SIGHASH
    signature = b""
    while len(signature) < SIGNATURE_SIZE:
        signature += backend.exchange(CLA, InsType.KEY_SWITCH, NEXT_SIGNATURE_PART).data
    assert len(signature) == SIGNATURE_SIZE
    assert hashlib.sha256(signature).hexdigest() == SIGNATURE_SHA256
    # It is given out once.
    backend.wait_for_home_screen()
    assert refusal(backend, NEXT_SIGNATURE_PART, 0, b"") == Errors.SW_BAD_STATE


def test_largest_payment_whose_signature_another_command_ends(
    backend: BackendInterface, scenario_navigator: NavigateWithScenario
) -> None:
    assert refusal(backend, NEXT_SIGNATURE_PART, 0, b"") == Errors.SW_BAD_STATE
    sighash = approve_payment(backend, scenario_navigator, largest_payment(), "payment_largest")
    assert sighash == LARGEST_PAYMENT_SIGHASH
    assert len(backend.exchange(CLA, InsType.KEY_SWITCH, NEXT_SIGNATURE_PART).data) == 255
    assert refusal(backend, P1.P1_FIRST, MORE_PIECES, payment(b"", b"")[:255]) == Errors.SW_BAD_STATE
    assert refusal(backend, NEXT_SIGNATURE_PART, 0, b"") == Errors.SW_BAD_STATE


# Without the rest of the address that the user entered, the review starts with a warning. This one has
# the longest memo.
def test_payment_rejected(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with pytest.raises(ExceptionRAPDU) as e, send_payment(backend, payment(b"", b"x" * 512)):
        answer_question(scenario_navigator, "payment_check", "Check", approve=True)
        backend.wait_for_text_on_screen("Address cannot", timeout=60)
        unverified_address_consent(scenario_navigator, "payment", is_shown=True)
        scenario_navigator.review_reject(test_name="payment_reject")
    assert e.value.status == Errors.SW_DENY
    assert refusal(backend, NEXT_SIGNATURE_PART, 0, b"") == Errors.SW_BAD_STATE


def new_address(backend: BackendInterface, account: int = 0) -> AbstractContextManager[None]:
    """Has the app show the account's address that commits to its Bonsai key."""
    return ZcashCommandSender(backend).get_shielded_address_with_confirmation(
        path=f"m/32'/133'/{account}'",
        transparent_path=f"m/44'/133'/{account}'/0/0",
        mode=GetShieldedAddressMode.BONSAI_UADDRESS,
    )


def review_new_address(backend: BackendInterface, scenario_navigator: NavigateWithScenario, approve: bool) -> None:
    """Goes through the review of the address, comparing its screens."""
    # The app first works out its Bonsai key.
    backend.wait_for_text_on_screen("Verify", timeout=60)
    scenario = NavigationScenarioData(scenario_navigator.device, backend, UseCase.ADDRESS_CONFIRMATION, approve)
    scenario_navigator.navigator.navigate_until_text_and_compare(
        navigate_instruction=scenario.navigation,
        validation_instructions=scenario.validation,
        text=scenario.pattern,
        path=scenario_navigator.screenshot_path,
        test_case_name=f"new_address_{'approve' if approve else 'reject'}",
        screen_change_before_first_instruction=False,
    )


def test_new_address(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with new_address(backend):
        review_new_address(backend, scenario_navigator, approve=True)
    response = backend.last_async_response
    assert response is not None
    assert unpack_len_prefixed_utf8_response(response.data) == OWN_UNIFIED_ADDRESS


def test_new_address_rejected(backend: BackendInterface, scenario_navigator: NavigateWithScenario) -> None:
    with pytest.raises(ExceptionRAPDU) as e, new_address(backend):
        review_new_address(backend, scenario_navigator, approve=False)
    assert e.value.status == Errors.SW_DENY
    assert not e.value.data


def test_new_address_refused(backend: BackendInterface) -> None:
    """Of an account that has none, or with no screen to approve it on."""
    with pytest.raises(ExceptionRAPDU) as e, new_address(backend, account=1):
        pass
    assert e.value.status == Errors.SW_INVALID_TRANSACTION
    with pytest.raises(ExceptionRAPDU) as e:
        ZcashCommandSender(backend).get_shielded_address(
            path="m/32'/133'/0'",
            transparent_path="m/44'/133'/0'/0/0",
            mode=GetShieldedAddressMode.BONSAI_UADDRESS,
        )
    assert e.value.status == Errors.SW_WRONG_P1P2


# A Nano X has too little RAM for the proof, so it refuses the command before it reads the request,
# and has no address that a key switch would lead to.
def test_key_switch_refused_on_nanox(backend: BackendInterface) -> None:
    assert refusal(backend, P1.P1_FIRST, LAST_PIECE, PREPARE_REQUEST) == Errors.SW_INS_NOT_SUPPORTED
    with pytest.raises(ExceptionRAPDU) as e, new_address(backend):
        pass
    assert e.value.status == Errors.SW_INS_NOT_SUPPORTED
