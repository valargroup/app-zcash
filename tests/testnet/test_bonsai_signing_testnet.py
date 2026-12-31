"""Bonsai signatures of PQ inputs, checked against Common's ZIP 248 digests and the reference verifier."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from application_client.pczt import (
    PcztGlobal,
    PcztPqInput,
    PcztPqOutput,
    PcztTransparentInput,
    PcztTransparentOutput,
    PqChangeKey,
)
from application_client.zcash_bonsai import BonsaiKey, set_up_key, sign_pq_input, top_path
from application_client.zcash_command_sender import Errors, ZcashCommandSender
from application_client.zcash_response_unpacker import unpack_get_public_key_response
from application_client.zcash_utils import ripemd160
from application_client.zpq_verify import verify
from ecdsa import SECP256k1, VerifyingKey
from ecdsa.keys import BadSignatureError
from ecdsa.util import sigdecode_der
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavigateWithScenario
from v7_withdrawals import legacy_script, save_signatures, withdrawal

from .helpers import p2pkh_script, review_approve

V7_GLOBAL = PcztGlobal(tx_version=7, version_group_id=0x8787A320, consensus_branch_id=0x42E13092, coin_type=1)
PQ_SIGNING_CONTEXT = b"ZcashT"

# Computed by tests/bonsai-vectors: a v7 transaction spending a coin of Bonsai key (0, 0) and, in
# the mixed one, a coin of the legacy key `LEGACY_PATH`, paying all but the conventional fee to `42` x 20.
_NU8_V7_PQ_SPEND_SIGHASH = bytes.fromhex("145b05a0605b41e0099e47bcfcbcc12671cb76b97a46776688a75e20c791e6b8")
# The PQ spend again, returning `PQ_CHANGE_VALUE` of the payment to Bonsai key (0, 1).
_NU8_V7_PQ_CHANGE_SIGHASH = bytes.fromhex("778738b475bfd12318708f05f1380a1cff07ed6525bf5645514f4c2f5507aeba")
_NU8_V7_MIXED_PQ_SIGHASH = bytes.fromhex("c945e57349395987ba1f60a72eff8f651e58291a9f5ef32344aec6b758f4d4e6")
_NU8_V7_MIXED_LEGACY_SIGHASH = bytes.fromhex("b227bef566ab60924647505d308239fa5552c76efc70a922816dfb9cf1740c29")
LEGACY_PATH = "m/44'/1'/0'/0/2"
LEGACY_KEY_HASH = bytes.fromhex("26c680ec6ac9c0ed760177f92096f1c5571b72ef")
LEGACY_VALUE = 81_630_485
PQ_COIN_VALUE = 1_000_000
PQ_CHANGE_VALUE = 400_000
FEE = 250_000
MIXED_FEE = 255_000


def _commitment(key: BonsaiKey) -> bytes:
    """The commitment of `key`'s single-key script."""
    return hashlib.blake2b(
        bytes([len(key.public_key)]) + key.public_key + b"\xba", digest_size=32, person=b"ZcashIP273Script"
    ).digest()


def _pq_change(key: BonsaiKey, account: int, index: int, pays: BonsaiKey | None = None) -> PcztPqOutput:
    """`PQ_CHANGE_VALUE` back to `key`, which is key `index` of `account`. The coin pays `pays`
    instead when given."""
    return PcztPqOutput(
        value=PQ_CHANGE_VALUE,
        commitment=_commitment(pays or key),
        change_key=PqChangeKey(account=account, index=index, public_key=key.public_key, tag=key.tag),
    )


def _pq_input(key: BonsaiKey) -> PcztPqInput:
    commitment = _commitment(key)
    return PcztPqInput(
        prevout_txid=bytes([0x77] * 32),
        prevout_index=1,
        sequence=0xFFFF_FFFF,
        coin=PcztPqOutput(value=PQ_COIN_VALUE, commitment=commitment),
        account=0,
        index=0,
        public_key=key.public_key,
        tag=key.tag,
    )


def _legacy_input() -> PcztTransparentInput:
    return PcztTransparentInput(
        prevout_txid=bytes.fromhex("58854aa4e2e3b82aa2040c0bc3a6dc9b8ac6acb5e15bf0cfeacd09e77249c18a"),
        prevout_index=0,
        value=LEGACY_VALUE,
        script_pubkey=p2pkh_script(LEGACY_KEY_HASH),
        sequence=bytes(4),
        signing_path=LEGACY_PATH,
    )


def _payment(legacy: bool) -> PcztTransparentOutput:
    return PcztTransparentOutput(
        value=(LEGACY_VALUE if legacy else 0) + PQ_COIN_VALUE - (MIXED_FEE if legacy else FEE),
        script_pubkey=p2pkh_script(bytes([0x42] * 20)),
    )


def _ecdsa_signature_is_valid(public_key: bytes, signature: bytes, digest: bytes) -> bool:
    der = bytes([signature[0] & 0xFE]) + signature[1:]
    try:
        return VerifyingKey.from_string(public_key, curve=SECP256k1).verify_digest(der, digest, sigdecode=sigdecode_der)
    except BadSignatureError:
        return False


def test_pq_spend_signs(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)

    with client.send_pczt(V7_GLOBAL, [], [_payment(False)], pq_inputs=[_pq_input(key)], pq_outputs=[]):
        review_approve(scenario_navigator, "test_pq_spend_signs")

    signature = sign_pq_input(client, key, 0)
    assert verify(key.public_key, _NU8_V7_PQ_SPEND_SIGHASH, signature, PQ_SIGNING_CONTEXT)
    save_signatures("pq_spend", {"pq": signature.hex()})


def test_pq_buttons_during_signing(device, backend, scenario_navigator: NavigateWithScenario):
    """Navigation during signature delivery leaves the approved payment intact."""
    if not device.is_nano:
        pytest.skip("Only Nano devices have navigation buttons")

    class ButtonPressingClient(ZcashCommandSender):
        def pczt_sign_pq_next(self):
            chunk = super().pczt_sign_pq_next()
            if chunk.data and not self.pressed:
                self.pressed = True
                for _ in range(3):
                    backend.right_click()
                    backend.left_click()
                backend.wait_for_text_on_screen("Signing 1/1")
            return chunk

    client = ButtonPressingClient(backend)
    client.pressed = False
    key = set_up_key(client, 0, 0)
    with client.send_pczt(V7_GLOBAL, [], [_payment(False)], pq_inputs=[_pq_input(key)], pq_outputs=[]):
        review_approve(scenario_navigator, None, compare=False)

    backend.wait_for_text_on_screen("Signing 1/1")
    signature = sign_pq_input(client, key, 0)
    assert client.pressed
    assert verify(key.public_key, _NU8_V7_PQ_SPEND_SIGHASH, signature, PQ_SIGNING_CONTEXT)
    backend.wait_for_home_screen()


def test_mixed_spend_signs_both_inputs(backend, scenario_navigator: NavigateWithScenario):
    """The legacy signature comes first: finishing it must not drop the PQ input still to sign."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    public_key, _, _ = unpack_get_public_key_response(client.get_public_key(path=LEGACY_PATH).data)
    compressed = bytes([2 + public_key[64] % 2]) + public_key[1:33]
    assert ripemd160(hashlib.sha256(compressed).digest()) == LEGACY_KEY_HASH

    with client.send_pczt(V7_GLOBAL, [_legacy_input()], [_payment(True)], pq_inputs=[_pq_input(key)], pq_outputs=[]):
        review_approve(scenario_navigator, None, compare=False)

    legacy = client.pczt_sign_transparent(input_index=0).data
    assert _ecdsa_signature_is_valid(public_key, legacy[:-1], _NU8_V7_MIXED_LEGACY_SIGHASH)
    signature = sign_pq_input(client, key, 0)
    assert verify(key.public_key, _NU8_V7_MIXED_PQ_SIGHASH, signature, PQ_SIGNING_CONTEXT)
    save_signatures("legacy_pq", {"pq": signature.hex(), "legacy": legacy_script(legacy, compressed)})


@pytest.mark.parametrize(
    "tamper",
    [
        lambda pq_input: replace(pq_input, tag=bytes([pq_input.tag[0] ^ 1]) + pq_input.tag[1:]),
        lambda pq_input: replace(pq_input, index=1),
        lambda pq_input: replace(pq_input, coin=replace(pq_input.coin, commitment=bytes(32))),
    ],
    ids=["bad_tag", "tag_of_another_key", "coin_of_another_key"],
)
def test_pq_input_not_ours_refused(backend, tamper):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)

    with pytest.raises(ExceptionRAPDU) as e:
        with client.send_pczt(V7_GLOBAL, [], [_payment(False)], pq_inputs=[tamper(_pq_input(key))], pq_outputs=[]):
            pass
    assert e.value.status == Errors.SW_INVALID_TRANSACTION


def test_pq_sign_before_review_refused(backend):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    client._send_pczt_header(V7_GLOBAL)  # pylint: disable=protected-access
    client._send_pczt_transparent_inputs([])  # pylint: disable=protected-access
    client._send_pczt_transparent_outputs_sync([_payment(False)])  # pylint: disable=protected-access
    client._send_pczt_pq_inputs([_pq_input(key)])  # pylint: disable=protected-access

    with pytest.raises(ExceptionRAPDU) as e:
        client.pczt_sign_pq(0)
    assert e.value.status == Errors.SW_BAD_STATE


def test_pq_bad_top_path_refused(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    with client.send_pczt(V7_GLOBAL, [], [_payment(False)], pq_inputs=[_pq_input(key)], pq_outputs=[]):
        review_approve(scenario_navigator, None, compare=False)

    leaf = int.from_bytes(client.pczt_sign_pq(0).data, "big")
    path = top_path(key, leaf ^ 1)
    client.pczt_sign_pq_path(path[:255], more=True)
    with pytest.raises(ExceptionRAPDU) as e:
        client.pczt_sign_pq_path(path[255:], more=False)
    assert e.value.status == Errors.SW_INVALID_TRANSACTION
    # The refused path drops the signature.
    with pytest.raises(ExceptionRAPDU) as e:
        client.pczt_sign_pq_next()
    assert e.value.status == Errors.SW_BAD_STATE
    backend.wait_for_home_screen()


def test_pq_abandon_verified_signature(backend, scenario_navigator: NavigateWithScenario):
    """A new header discards unread bytes, even after the first verified reply."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    with client.send_pczt(V7_GLOBAL, [], [_payment(False)], pq_inputs=[_pq_input(key)], pq_outputs=[]):
        review_approve(scenario_navigator, None, compare=False)

    leaf = int.from_bytes(client.pczt_sign_pq(0).data, "big")
    path = top_path(key, leaf)
    client.pczt_sign_pq_path(path[:255], more=True)
    client.pczt_sign_pq_path(path[255:], more=False)
    assert len(client.pczt_sign_pq_next().data) == 255
    client.get_version()
    assert len(client.pczt_sign_pq_next().data) == 255
    client._send_pczt_header(V7_GLOBAL)  # pylint: disable=protected-access
    with pytest.raises(ExceptionRAPDU) as error:
        client.pczt_sign_pq_next()
    assert error.value.status == Errors.SW_BAD_STATE


def test_pq_change_to_another_account_refused(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    change_path = "m/44'/1'/1'/1/0"
    change_key, _, _ = unpack_get_public_key_response(client.get_public_key(path=change_path).data)
    compressed = bytes([2 + change_key[64] % 2]) + change_key[1:33]
    payment = replace(_payment(False), value=PQ_COIN_VALUE - FEE - 1000)
    change = PcztTransparentOutput(
        value=1000, script_pubkey=p2pkh_script(ripemd160(hashlib.sha256(compressed).digest())), signing_path=change_path
    )
    with client.send_pczt(V7_GLOBAL, [], [payment, change], pq_inputs=[_pq_input(key)], pq_outputs=[]):
        review_approve(scenario_navigator, None, compare=False)

    with pytest.raises(ExceptionRAPDU) as e:
        client.pczt_sign_pq(0)
    assert e.value.status == Errors.SW_CONDITIONS_OF_USE_NOT_SATISFIED


def test_pq_signs_in_a_large_transaction(backend, scenario_navigator: NavigateWithScenario):
    """The signature state goes on the heap while signing, so it must still fit beside everything a
    large transaction keeps there: 8 PQ inputs, 16 legacy inputs and 4 outputs."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    legacy_inputs = [replace(_legacy_input(), prevout_index=i) for i in range(16)]
    pq_inputs = [replace(_pq_input(key), prevout_index=i) for i in range(8)]
    payments = [replace(_payment(False), value=1000) for _ in range(2)]
    pq_outputs = [PcztPqOutput(value=1000, commitment=bytes([i]) * 32) for i in range(2)]

    with client.send_pczt(V7_GLOBAL, legacy_inputs, payments, pq_inputs=pq_inputs, pq_outputs=pq_outputs):
        review_approve(scenario_navigator, None, compare=False)

    for index in (0, 7):
        assert len(sign_pq_input(client, key, index)) == 7812


def test_pq_signs_32_inputs_with_change(backend, scenario_navigator: NavigateWithScenario, review_pages):
    """One approval covers every input, even when the highest index signs first."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    inputs = [replace(_pq_input(key), prevout_index=i) for i in range(32)]
    vector = json.loads(Path(__file__).with_name("pq_32.json").read_text())
    digests = vector["digests"]
    assert len(digests) == len(inputs)
    paid = len(inputs) * PQ_COIN_VALUE - PQ_CHANGE_VALUE - vector["fee"]
    payment = PcztPqOutput(value=paid, commitment=bytes([42]) * 32)

    review_pages.clear()
    with client.send_pczt(V7_GLOBAL, [], [], pq_inputs=inputs, pq_outputs=[payment, _pq_change(key, 0, 0)]):
        review_approve(scenario_navigator, None, compare=False)

    review = " ".join(review_pages)
    assert "Output #1 amount" in review
    assert "0.23695000 ZEC" in review
    assert "0.07905000 ZEC" in review
    assert review.count("tutest1") == 1
    assert "Output #2" not in review
    assert "0.00400000 ZEC" not in review

    signatures = [""] * len(inputs)
    for position, index in enumerate(reversed(range(len(inputs))), start=1):
        if position in (1, 7, 32):
            backend.wait_for_text_on_screen(f"Signing {position}/32")
        signature = sign_pq_input(client, key, index)
        assert verify(key.public_key, bytes.fromhex(digests[index]), signature, PQ_SIGNING_CONTEXT), index
        signatures[index] = signature.hex()
    save_signatures("pq_32", {"pq": signatures})

    # The last distinct input ends the approval.
    backend.wait_for_home_screen()
    with pytest.raises(ExceptionRAPDU) as e:
        client.pczt_sign_pq(0)
    assert e.value.status == Errors.SW_BAD_STATE


def test_pq_refuses_33_inputs_before_review(backend):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    inputs = [replace(_pq_input(key), prevout_index=i) for i in range(33)]
    payment = PcztPqOutput(value=len(inputs) * PQ_COIN_VALUE - FEE, commitment=bytes([42]) * 32)

    with pytest.raises(ExceptionRAPDU) as e:
        with client.send_pczt(V7_GLOBAL, [], [], pq_inputs=inputs, pq_outputs=[payment]):
            pytest.fail("An oversized input list reached review")
    assert e.value.status == Errors.SW_INVALID_TRANSACTION


def test_pq_change_self_transfer(backend, scenario_navigator: NavigateWithScenario, review_pages):
    """Even without an output tag, a self-transfer shows the account and amount."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 1, 0)
    inputs = [replace(_pq_input(key), account=1)]
    output = PcztPqOutput(value=PQ_COIN_VALUE - FEE, commitment=_commitment(key))
    review_pages.clear()
    with client.send_pczt(V7_GLOBAL, [], [], pq_inputs=inputs, pq_outputs=[output]):
        review_approve(scenario_navigator, None, compare=False)

    review = " ".join(review_pages)
    assert "Output #1 amount" in review
    assert "0.00750000 ZEC" in review
    assert "2nd Account" in review
    assert "tutest1" not in review
    assert len(sign_pq_input(client, key, 0)) == 7812


def test_shielded_spend_reveals_pq_change(backend, scenario_navigator: NavigateWithScenario, review_pages):
    """A public return stays visible beside a recipient when the transaction spends Orchard funds."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    orchard = withdrawal("testnet")
    payment = replace(_payment(False), value=PQ_COIN_VALUE + orchard.value_balance - FEE - PQ_CHANGE_VALUE)
    review_pages.clear()
    with client.send_pczt(
        V7_GLOBAL, [], [payment], orchard_bundle=orchard, pq_inputs=[_pq_input(key)], pq_outputs=[_pq_change(key, 0, 0)]
    ):
        review_approve(scenario_navigator, None, compare=False)

    review = " ".join(review_pages)
    assert "Output #2 amount" in review
    assert "0.00400000 ZEC" in review
    assert "1st Account" in review
    assert "tutest1" not in review
    assert len(client.pczt_sign_orchard(action_index=0).data) == 64


@pytest.mark.parametrize("legacy", [False, True], ids=["pq", "legacy"])
def test_hidden_pq_change_binds_signing_account(backend, scenario_navigator: NavigateWithScenario, review_pages, legacy):
    """A return to account 1 from the second input prevents signing an account 0 input."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 1, 0)
    other = replace(_pq_input(key), account=1, prevout_index=2)
    inputs = [other] if legacy else [_pq_input(set_up_key(client, 0, 0)), other]
    value = (LEGACY_VALUE if legacy else PQ_COIN_VALUE) + PQ_COIN_VALUE
    payment = replace(_payment(False), value=value - MIXED_FEE - PQ_CHANGE_VALUE)
    change = PcztPqOutput(value=PQ_CHANGE_VALUE, commitment=_commitment(key))
    review_pages.clear()
    with client.send_pczt(V7_GLOBAL, [_legacy_input()] if legacy else [], [payment], pq_inputs=inputs, pq_outputs=[change]):
        review_approve(scenario_navigator, None, compare=False)

    review = " ".join(review_pages)
    assert "Output #1 amount" in review
    assert "Output #2" not in review
    with pytest.raises(ExceptionRAPDU) as error:
        if legacy:
            client.pczt_sign_transparent(input_index=0)
        else:
            client.pczt_sign_pq(0)
    assert error.value.status == Errors.SW_CONDITIONS_OF_USE_NOT_SATISFIED


@pytest.mark.parametrize("legacy", [False, True], ids=["two-pq", "legacy-and-pq"])
def test_multiple_transparent_change_outputs_refused(backend, legacy):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    change = _pq_change(key, 0, 0)
    outputs = []
    pq_outputs = [change]
    if legacy:
        path = "m/44'/1'/0'/1/0"
        public_key, _, _ = unpack_get_public_key_response(client.get_public_key(path=path).data)
        compressed = bytes([2 + public_key[64] % 2]) + public_key[1:33]
        script = p2pkh_script(ripemd160(hashlib.sha256(compressed).digest()))
        outputs.append(PcztTransparentOutput(value=350_000, script_pubkey=script, signing_path=path))
    else:
        pq_outputs.append(replace(change, value=350_000, change_key=None))

    with pytest.raises(ExceptionRAPDU) as error:
        with client.send_pczt(V7_GLOBAL, [], outputs, pq_inputs=[_pq_input(key)], pq_outputs=pq_outputs):
            pass
    assert error.value.status == Errors.SW_INVALID_TRANSACTION


@pytest.mark.parametrize("legacy_only", [True, False], ids=["legacy-only", "spent-nonzero-index"])
def test_owned_pq_payment(backend, scenario_navigator: NavigateWithScenario, review_pages, legacy_only):
    """Ownership alone and spending a matching key at index one both leave a payment visible."""
    client = ZcashCommandSender(backend)
    index = 0 if legacy_only else 1
    key = set_up_key(client, 0, index)
    legacy = [_legacy_input()] if legacy_only else []
    inputs = [] if legacy_only else [replace(_pq_input(key), index=index)]
    value = LEGACY_VALUE if legacy_only else PQ_COIN_VALUE
    output = replace(_pq_change(key, 0, index), value=value - FEE)
    review_pages.clear()
    with client.send_pczt(V7_GLOBAL, legacy, [], pq_inputs=inputs, pq_outputs=[output]):
        review_approve(scenario_navigator, None, compare=False)

    review = " ".join(review_pages)
    assert "Output #1 amount" in review
    assert "1st Account" in review
    assert "Output #1 change" not in review


def test_pq_change_checks_supplied_output_key(backend):
    """A matching input cannot excuse a false output key origin."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    output = replace(_pq_change(key, 0, 1), value=PQ_COIN_VALUE - FEE)
    with pytest.raises(ExceptionRAPDU) as error:
        with client.send_pczt(V7_GLOBAL, [], [], pq_inputs=[_pq_input(key)], pq_outputs=[output]):
            pass
    assert error.value.status == Errors.SW_INVALID_TRANSACTION


def test_pq_change_signs(backend, scenario_navigator: NavigateWithScenario):
    """The return to key (0, 1) appears as an owned payment beside the recipient and fee."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    change_key = set_up_key(client, 0, 1)
    payment = replace(_payment(False), value=PQ_COIN_VALUE - FEE - PQ_CHANGE_VALUE)

    with client.send_pczt(V7_GLOBAL, [], [payment], pq_inputs=[_pq_input(key)], pq_outputs=[_pq_change(change_key, 0, 1)]):
        review_approve(scenario_navigator, "test_pq_change_signs")

    signature = sign_pq_input(client, key, 0)
    assert verify(key.public_key, _NU8_V7_PQ_CHANGE_SIGHASH, signature, PQ_SIGNING_CONTEXT)
    save_signatures("pq_change", {"pq": signature.hex()})


def test_pq_change_output_to_another_account_signs(backend, scenario_navigator: NavigateWithScenario):
    """A payment to account 1 from account 0 shows the receiving account."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    other_account_key = set_up_key(client, 1, 0)
    payment = replace(_payment(False), value=PQ_COIN_VALUE - FEE - PQ_CHANGE_VALUE)
    with client.send_pczt(V7_GLOBAL, [], [payment], pq_inputs=[_pq_input(key)], pq_outputs=[_pq_change(other_account_key, 1, 0)]):
        review_approve(scenario_navigator, "test_pq_change_output_to_another_account_signs")

    assert len(sign_pq_input(client, key, 0)) == 7812
