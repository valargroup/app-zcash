# pylint: disable=C0301,protected-access

import copy

import pytest
from application_client.pczt import (
    UA_TYPECODE_ORCHARD,
    UA_TYPECODE_P2PKH,
    UA_TYPECODE_P2SH,
    UA_TYPECODE_SAPLING,
    PcztGlobal,
    PcztIronwoodBundle,
    PcztOrchardBundle,
    PcztTransparentInput,
    PcztTransparentOutput,
    output_account_extension,
    user_address_extension,
)
from application_client.zcash_command_sender import Errors, ZcashCommandSender
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavigateWithScenario

from .own_account_consent import own_account_consent
from .own_account_vectors import (
    IRONWOOD_ACCOUNT_1_EXTERNAL_NO_OVK,
    IRONWOOD_ACCOUNT_1_INTERNAL_NO_OVK,
    ORCHARD_ACCOUNT_1_EXTERNAL_NO_OVK,
    ORCHARD_ACCOUNT_1_INTERNAL_NO_OVK,
    own_account_ironwood_action,
    own_account_orchard_action,
)
from .refused_output import (
    REVIEWED_TRANSPARENT_INPUT,
    REVIEWED_TRANSPARENT_OUTPUT,
    assert_output_refused_at_review,
)
from .test_pczt import (
    _mixed_real_and_dummy_orchard_bundle,
    _own_account_orchard_bundle,
    _review_approve,
    _send_own_account_orchard,
    _transparent_to_orchard_bundle,
)
from .test_pczt_ironwood import (
    PCZT_V6_GLOBAL,
    _dummy_ironwood_action,
    _ironwood_bundle_with_external_recipient,
    _mixed_real_and_dummy_ironwood_bundle,
    _own_account_ironwood_bundle,
    _review_reject_up_to_the_choice,
    _send_own_account_ironwood,
    _valid_orchard_bundle,
)
from .test_pczt_ironwood import (
    _review_approve as _ironwood_review_approve,
)
from .unverified_address_consent import unverified_address_consent

# Receivers of the three-receiver unified address of the ZIP 316 test vectors.
VECTOR_P2PKH = bytes.fromhex("cad268758c5e71493066446b98e71df9d1d6a5ca")
VECTOR_SAPLING = bytes.fromhex(
    "9f6e0bf90a18fc0b9b83ae9f23ad4358648638482b5def8975635b66fd8a708335f9235a3186ec0f033f84"
)
VECTOR_ORCHARD = bytes.fromhex(
    "cecbe5e689a453a3fe10ccf7617e6c1fb382819d7fc9200a1f42092ac84a30378f8c1fb90dff71a6d5042d"
)

# The paid receiver of a shielded output is the one decrypted from the note, so only the others travel.
SHIELDED_ITEMS = [(UA_TYPECODE_P2PKH, VECTOR_P2PKH), (UA_TYPECODE_SAPLING, VECTOR_SAPLING)]
TRANSPARENT_ITEMS = [(UA_TYPECODE_SAPLING, VECTOR_SAPLING), (UA_TYPECODE_ORCHARD, VECTOR_ORCHARD)]

TRANSPARENT_PATH = "m/44'/133'/0'/0/2"
TRANSPARENT_INPUT = PcztTransparentInput(
    prevout_txid=bytes.fromhex("58854aa4e2e3b82aa2040c0bc3a6dc9b8ac6acb5e15bf0cfeacd09e77249c18a"),
    prevout_index=0,
    value=81630485,
    script_pubkey=bytes.fromhex("76a914ca3ba17907dde979bf4e88f5c1be0ddf0847b25d88ac"),
    sequence=bytes.fromhex("00000000"),
    signing_path=TRANSPARENT_PATH,
)
P2PKH_SCRIPT = bytes.fromhex("76a914ca3ba17907dde979bf4e88f5c1be0ddf0847b25d88ac")
P2SH_SCRIPT = bytes.fromhex("a914217e3298b6a963a8722b0e7c7d8f3aff1d9472bd87")


def _transparent_output(script_pubkey: bytes, extensions: bytes, signing_path: str | None = None) -> PcztTransparentOutput:
    return PcztTransparentOutput(
        value=81628565,
        script_pubkey=script_pubkey,
        signing_path=signing_path,
        output_extensions=extensions,
    )


def _orchard_bundle(extensions: bytes) -> PcztOrchardBundle:
    bundle = _transparent_to_orchard_bundle()
    bundle.actions[0].output_extensions = extensions
    return bundle


def _send_transparent(client: ZcashCommandSender, output: PcztTransparentOutput):
    return client.send_pczt(
        pczt_global=PcztGlobal(),
        transparent_inputs=[TRANSPARENT_INPUT],
        transparent_outputs=[output],
    )


def _send_orchard(client: ZcashCommandSender, bundle: PcztOrchardBundle):
    return client.send_pczt(
        pczt_global=PcztGlobal(),
        transparent_inputs=[TRANSPARENT_INPUT],
        transparent_outputs=[],
        orchard_bundle=bundle,
    )


def _assert_refused_then_answers(client: ZcashCommandSender, send) -> None:
    with pytest.raises(ExceptionRAPDU) as error:
        with send():
            pass
    assert error.value.status == Errors.SW_INVALID_TRANSACTION
    assert client.get_version().status == 0x9000


def _assert_refused_at_review_then_answers(scenario_navigator: NavigateWithScenario, client: ZcashCommandSender, send) -> None:
    """A refused shielded output is answered where the review would start, like any other."""
    assert_output_refused_at_review(scenario_navigator, send())
    assert client.get_version().status == 0x9000


@pytest.mark.parametrize(
    "script_pubkey, name",
    [(P2PKH_SCRIPT, "p2pkh"), (P2SH_SCRIPT, "p2sh")],
    ids=["p2pkh", "p2sh"],
)
def test_pczt_transparent_user_address_is_shown_in_full(backend, scenario_navigator: NavigateWithScenario, script_pubkey, name):
    client = ZcashCommandSender(backend)
    output = _transparent_output(script_pubkey, user_address_extension(TRANSPARENT_ITEMS))

    with _send_transparent(client, output):
        _review_approve(scenario_navigator, f"test_pczt_transparent_user_address_{name}")

    assert len(client.pczt_sign_transparent(input_index=0).data) > 0


TRANSPARENT_REFUSED = {
    "empty": user_address_extension([]),
    "transparent_typecode": user_address_extension(
        [(UA_TYPECODE_P2PKH, VECTOR_P2PKH), (UA_TYPECODE_SAPLING, VECTOR_SAPLING)]
    ),
    "account_tag": output_account_extension(1),
    "repeated_tag": user_address_extension(TRANSPARENT_ITEMS) + user_address_extension(TRANSPARENT_ITEMS),
    "out_of_order": user_address_extension(TRANSPARENT_ITEMS[::-1]),
    "truncated": user_address_extension(TRANSPARENT_ITEMS)[:-1],
}


@pytest.mark.parametrize("extensions", TRANSPARENT_REFUSED.values(), ids=TRANSPARENT_REFUSED.keys())
def test_pczt_transparent_malformed_user_address_is_refused(backend, extensions: bytes):
    client = ZcashCommandSender(backend)
    output = _transparent_output(P2PKH_SCRIPT, extensions)

    _assert_refused_then_answers(client, lambda: _send_transparent(client, output))


def test_pczt_transparent_user_address_after_a_derivation_is_refused(backend):
    """A change output carries a derivation, which consumes the packet: nothing may follow it."""
    client = ZcashCommandSender(backend)
    output = _transparent_output(P2PKH_SCRIPT, user_address_extension(TRANSPARENT_ITEMS), signing_path="m/44'/133'/0'/1/0")

    _assert_refused_then_answers(client, lambda: _send_transparent(client, output))


def test_pczt_transparent_output_without_the_tag_is_unchanged(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)

    with _send_transparent(client, _transparent_output(P2PKH_SCRIPT, b"")):
        _review_approve(scenario_navigator, "test_pczt_transparent_user_address_absent")

    assert len(client.pczt_sign_transparent(input_index=0).data) > 0


def test_pczt_orchard_user_address_is_shown_without_a_warning(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)

    with _send_orchard(client, _orchard_bundle(user_address_extension(SHIELDED_ITEMS))):
        _review_approve(scenario_navigator, "test_pczt_orchard_user_address")

    assert len(client.pczt_sign_transparent(input_index=0).data) > 0


def test_pczt_orchard_empty_user_address_is_shown_without_a_warning(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)

    with _send_orchard(client, _orchard_bundle(user_address_extension([]))):
        _review_approve(scenario_navigator, "test_pczt_orchard_user_address_empty")

    assert len(client.pczt_sign_transparent(input_index=0).data) > 0


def test_pczt_orchard_output_without_the_tag_warns_then_signs(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    name = "test_pczt_orchard_user_address_absent"

    with _send_orchard(client, _orchard_bundle(b"")):
        unverified_address_consent(scenario_navigator, name)
        _review_approve(scenario_navigator, name, warning_answered=True)

    assert len(client.pczt_sign_transparent(input_index=0).data) > 0


def test_pczt_orchard_rejecting_the_warning_denies_the_transaction(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    name = "test_pczt_orchard_user_address_warning_rejected"

    with pytest.raises(ExceptionRAPDU) as error:
        with _send_orchard(client, _orchard_bundle(b"")):
            unverified_address_consent(scenario_navigator, name, approve=False)
    assert error.value.status == Errors.SW_DENY
    # The rejection status screen holds off every command until it returns home.
    backend.wait_for_home_screen()

    with pytest.raises(ExceptionRAPDU):
        client.pczt_sign_transparent(input_index=0)
    assert client.get_version().status == 0x9000


def test_pczt_orchard_rejecting_the_review_after_the_warning_denies_the_transaction(
    backend, scenario_navigator: NavigateWithScenario
):
    client = ZcashCommandSender(backend)
    name = "test_pczt_orchard_user_address_review_rejected"

    with pytest.raises(ExceptionRAPDU) as error:
        with _send_orchard(client, _orchard_bundle(b"")):
            unverified_address_consent(scenario_navigator, name)
            _review_reject_up_to_the_choice(scenario_navigator, name)
    assert error.value.status == Errors.SW_DENY


ORCHARD_REFUSED = {
    "orchard_typecode": user_address_extension([(UA_TYPECODE_ORCHARD, VECTOR_ORCHARD)]),
    "unknown_typecode": user_address_extension([(0x04, VECTOR_P2PKH)]),
    "out_of_order": user_address_extension(SHIELDED_ITEMS[::-1]),
    "duplicate": user_address_extension([(UA_TYPECODE_SAPLING, VECTOR_SAPLING), (UA_TYPECODE_SAPLING, VECTOR_SAPLING)]),
    "p2pkh_and_p2sh": user_address_extension([(UA_TYPECODE_P2PKH, VECTOR_P2PKH), (UA_TYPECODE_P2SH, VECTOR_P2PKH)]),
    "truncated": user_address_extension(SHIELDED_ITEMS)[:-1],
    "repeated_tag": user_address_extension(SHIELDED_ITEMS) + user_address_extension(SHIELDED_ITEMS),
}


@pytest.mark.parametrize("extensions", ORCHARD_REFUSED.values(), ids=ORCHARD_REFUSED.keys())
def test_pczt_orchard_malformed_user_address_is_refused(backend, extensions: bytes):
    client = ZcashCommandSender(backend)

    _assert_refused_then_answers(client, lambda: _send_orchard(client, _orchard_bundle(extensions)))


def test_pczt_orchard_user_address_on_a_dummy_output_is_refused(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    bundle = copy.deepcopy(_valid_orchard_bundle())
    dummy = bundle.actions[0]
    dummy.output_extensions = user_address_extension(SHIELDED_ITEMS)

    _assert_refused_at_review_then_answers(
        scenario_navigator,
        client,
        lambda: client.send_pczt(
            pczt_global=PcztGlobal(),
            transparent_inputs=[REVIEWED_TRANSPARENT_INPUT],
            transparent_outputs=[REVIEWED_TRANSPARENT_OUTPUT],
            orchard_bundle=bundle,
        ),
    )


def test_pczt_orchard_user_address_on_a_change_output_is_refused(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    bundle = copy.deepcopy(_mixed_real_and_dummy_orchard_bundle())
    change = next(action for action in bundle.actions if action.spend_value == 0 and action.value != 0)
    change.output_extensions = user_address_extension(SHIELDED_ITEMS)

    _assert_refused_at_review_then_answers(
        scenario_navigator,
        client,
        lambda: client.send_pczt(
            pczt_global=PcztGlobal(),
            transparent_inputs=[],
            transparent_outputs=[],
            orchard_bundle=bundle,
        ),
    )


def _ironwood_bundle(extensions: bytes) -> PcztIronwoodBundle:
    bundle = _ironwood_bundle_with_external_recipient()
    bundle.actions[0].output_extensions = extensions
    if extensions:
        # The extension block only follows the mandatory notePlaintextVersion byte.
        bundle.actions[0].note_plaintext_version = 0x03
    return bundle


def _send_ironwood(client: ZcashCommandSender, bundle: PcztIronwoodBundle):
    return client.send_pczt(
        pczt_global=PCZT_V6_GLOBAL,
        transparent_inputs=[],
        transparent_outputs=[],
        ironwood_bundle=bundle,
    )


def test_pczt_ironwood_user_address_is_shown_without_a_warning(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)

    with _send_ironwood(client, _ironwood_bundle(user_address_extension(SHIELDED_ITEMS))):
        _ironwood_review_approve(scenario_navigator, "test_pczt_ironwood_user_address")

    assert len(client.pczt_sign_ironwood(action_index=0).data) == 64


def test_pczt_ironwood_empty_user_address_is_shown_without_a_warning(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)

    with _send_ironwood(client, _ironwood_bundle(user_address_extension([]))):
        _ironwood_review_approve(scenario_navigator, "test_pczt_ironwood_user_address_empty")

    assert len(client.pczt_sign_ironwood(action_index=0).data) == 64


def test_pczt_ironwood_output_without_the_tag_warns_then_signs(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    name = "test_pczt_ironwood_user_address_absent"

    with _send_ironwood(client, _ironwood_bundle(b"")):
        unverified_address_consent(scenario_navigator, name)
        _ironwood_review_approve(scenario_navigator, name, warning_answered=True)

    assert len(client.pczt_sign_ironwood(action_index=0).data) == 64


def test_pczt_ironwood_rejecting_the_warning_denies_the_transaction(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)

    with pytest.raises(ExceptionRAPDU) as error:
        with _send_ironwood(client, _ironwood_bundle(b"")):
            unverified_address_consent(scenario_navigator, "test_pczt_ironwood_user_address_warning_rejected", approve=False)
    assert error.value.status == Errors.SW_DENY
    backend.wait_for_home_screen()

    with pytest.raises(ExceptionRAPDU):
        client.pczt_sign_ironwood(action_index=0)
    assert client.get_version().status == 0x9000


@pytest.mark.parametrize("extensions", ORCHARD_REFUSED.values(), ids=ORCHARD_REFUSED.keys())
def test_pczt_ironwood_malformed_user_address_is_refused(backend, extensions: bytes):
    client = ZcashCommandSender(backend)

    _assert_refused_then_answers(client, lambda: _send_ironwood(client, _ironwood_bundle(extensions)))


def test_pczt_ironwood_user_address_on_a_dummy_output_is_refused(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    bundle = copy.deepcopy(_mixed_real_and_dummy_ironwood_bundle())
    dummy = next(action for action in bundle.actions if action.value == 0)
    dummy.output_extensions = user_address_extension(SHIELDED_ITEMS)
    dummy.note_plaintext_version = 0x03

    _assert_refused_at_review_then_answers(scenario_navigator, client, lambda: _send_ironwood(client, bundle))


def test_pczt_ironwood_user_address_on_a_change_output_is_refused(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    bundle = copy.deepcopy(_ironwood_bundle_with_external_recipient())
    bundle.actions[1] = _dummy_ironwood_action()
    bundle.actions[1].output_extensions = user_address_extension(SHIELDED_ITEMS)
    bundle.actions[1].note_plaintext_version = 0x03

    _assert_refused_at_review_then_answers(scenario_navigator, client, lambda: _send_ironwood(client, bundle))

# ── Transfers to another account of the same seed, with the address the user entered ──

ACCOUNT_AND_USER_ADDRESS = output_account_extension(1) + user_address_extension(SHIELDED_ITEMS)


def test_pczt_orchard_own_account_transfer_shows_the_user_address(backend, scenario_navigator: NavigateWithScenario):
    """The account, then the unified address the user entered, rebuilt around the receiver the note pays."""
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    action = own_account_orchard_action(ORCHARD_ACCOUNT_1_EXTERNAL_NO_OVK, extensions=ACCOUNT_AND_USER_ADDRESS)

    with _send_own_account_orchard(client, _own_account_orchard_bundle(action)):
        _review_approve(scenario_navigator, "test_pczt_orchard_own_account_transfer_user_address")

    assert client.own_account_prompts == [1]
    assert len(client.pczt_sign_orchard(action_index=0).data) == 64


def test_pczt_orchard_user_address_on_an_internal_own_account_output_is_refused(
    backend,
    scenario_navigator: NavigateWithScenario,
):
    """No user enters an internal address, so an address declared for one cannot be what the output pays. Refused
    when the action is parsed, like any failed account declaration: the host built the output."""
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    action = own_account_orchard_action(ORCHARD_ACCOUNT_1_INTERNAL_NO_OVK, extensions=ACCOUNT_AND_USER_ADDRESS)

    _assert_refused_then_answers(client, lambda: _send_own_account_orchard(client, _own_account_orchard_bundle(action)))
    assert client.own_account_prompts == [1]
    with pytest.raises(ExceptionRAPDU):
        client.pczt_sign_orchard(action_index=0)


def test_pczt_ironwood_own_account_transfer_shows_the_user_address(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    action = own_account_ironwood_action(IRONWOOD_ACCOUNT_1_EXTERNAL_NO_OVK, extensions=ACCOUNT_AND_USER_ADDRESS)

    with _send_own_account_ironwood(client, _own_account_ironwood_bundle(action)):
        _ironwood_review_approve(scenario_navigator, "test_pczt_ironwood_own_account_transfer_user_address")

    assert client.own_account_prompts == [1]
    assert len(client.pczt_sign_ironwood(action_index=0).data) == 64


def test_pczt_ironwood_user_address_on_an_internal_own_account_output_is_refused(
    backend,
    scenario_navigator: NavigateWithScenario,
):
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    action = own_account_ironwood_action(IRONWOOD_ACCOUNT_1_INTERNAL_NO_OVK, extensions=ACCOUNT_AND_USER_ADDRESS)

    _assert_refused_then_answers(client, lambda: _send_own_account_ironwood(client, _own_account_ironwood_bundle(action)))
    assert client.own_account_prompts == [1]
    with pytest.raises(ExceptionRAPDU):
        client.pczt_sign_ironwood(action_index=0)


def test_pczt_orchard_own_account_transfer_with_the_user_address_rejected_by_user(
    backend,
    scenario_navigator: NavigateWithScenario,
):
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    action = own_account_orchard_action(ORCHARD_ACCOUNT_1_EXTERNAL_NO_OVK, extensions=ACCOUNT_AND_USER_ADDRESS)

    with pytest.raises(ExceptionRAPDU) as error:
        with _send_own_account_orchard(client, _own_account_orchard_bundle(action)):
            _review_reject_up_to_the_choice(
                scenario_navigator, "test_pczt_orchard_own_account_transfer_user_address_rejected"
            )
    assert error.value.status == Errors.SW_DENY

    with pytest.raises(ExceptionRAPDU):
        client.pczt_sign_orchard(action_index=0)


def test_pczt_orchard_own_account_transfer_shows_the_empty_user_address(
    backend,
    scenario_navigator: NavigateWithScenario,
):
    """An entered address made of the paid receiver alone is the Orchard-only unified address."""
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    extensions = output_account_extension(1) + user_address_extension([])
    action = own_account_orchard_action(ORCHARD_ACCOUNT_1_EXTERNAL_NO_OVK, extensions=extensions)

    with _send_own_account_orchard(client, _own_account_orchard_bundle(action)):
        _review_approve(scenario_navigator, "test_pczt_orchard_own_account_transfer_user_address_empty")

    assert client.own_account_prompts == [1]
    assert len(client.pczt_sign_orchard(action_index=0).data) == 64


def test_pczt_ironwood_own_account_transfer_with_the_user_address_rejected_by_user(
    backend,
    scenario_navigator: NavigateWithScenario,
):
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    action = own_account_ironwood_action(IRONWOOD_ACCOUNT_1_EXTERNAL_NO_OVK, extensions=ACCOUNT_AND_USER_ADDRESS)

    with pytest.raises(ExceptionRAPDU) as error:
        with _send_own_account_ironwood(client, _own_account_ironwood_bundle(action)):
            _review_reject_up_to_the_choice(
                scenario_navigator, "test_pczt_ironwood_own_account_transfer_user_address_rejected"
            )
    assert error.value.status == Errors.SW_DENY

    with pytest.raises(ExceptionRAPDU):
        client.pczt_sign_ironwood(action_index=0)


def test_pczt_ironwood_own_account_transfer_shows_the_empty_user_address(
    backend,
    scenario_navigator: NavigateWithScenario,
):
    client = ZcashCommandSender(backend)
    client.own_account_consent = own_account_consent(scenario_navigator)
    extensions = output_account_extension(1) + user_address_extension([])
    action = own_account_ironwood_action(IRONWOOD_ACCOUNT_1_EXTERNAL_NO_OVK, extensions=extensions)

    with _send_own_account_ironwood(client, _own_account_ironwood_bundle(action)):
        _ironwood_review_approve(scenario_navigator, "test_pczt_ironwood_own_account_transfer_user_address_empty")

    assert client.own_account_prompts == [1]
    assert len(client.pczt_sign_ironwood(action_index=0).data) == 64


# One unified address of the test vectors, paid either through its transparent receiver or through its
# Orchard receiver: the address, the amount and the fee on the review are the same either way.
ORCHARD_RECIPIENT = _transparent_to_orchard_bundle().actions[0].recipient
SAME_ADDRESS_VALUE = _transparent_to_orchard_bundle().actions[0].value


def _p2pkh_script(pubkey_hash: bytes) -> bytes:
    return bytes.fromhex("76a914") + pubkey_hash + bytes.fromhex("88ac")


@pytest.mark.parametrize("paid_pool", ["transparent", "orchard"])
def test_pczt_user_address_review_states_the_paid_pool(backend, scenario_navigator: NavigateWithScenario, paid_pool):
    """The same unified address reviews differently depending on the receiver the output pays."""
    client = ZcashCommandSender(backend)
    if paid_pool == "transparent":
        output = PcztTransparentOutput(
            value=SAME_ADDRESS_VALUE,
            script_pubkey=_p2pkh_script(VECTOR_P2PKH),
            output_extensions=user_address_extension(
                [(UA_TYPECODE_SAPLING, VECTOR_SAPLING), (UA_TYPECODE_ORCHARD, ORCHARD_RECIPIENT)]
            ),
        )
        send = _send_transparent(client, output)
    else:
        send = _send_orchard(client, _orchard_bundle(user_address_extension(SHIELDED_ITEMS)))

    with send:
        _review_approve(scenario_navigator, f"test_pczt_user_address_paid_pool_{paid_pool}")

    assert len(client.pczt_sign_transparent(input_index=0).data) > 0
