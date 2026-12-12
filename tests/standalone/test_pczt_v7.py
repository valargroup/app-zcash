"""V7 signatures checked against Zakura Common, including every real shielded spend."""

import hashlib
import json
from dataclasses import asdict, dataclass, replace
from pathlib import Path

import pytest
from application_client.pczt import PcztIronwoodBundle, PcztOrchardBundle, PcztPqInput, PcztPqOutput, PcztTransparentInput
from application_client.zcash_bonsai import set_up_key, sign_pq_input
from application_client.zcash_command_sender import Errors, ZcashCommandSender
from application_client.zcash_response_unpacker import unpack_get_public_key_response
from application_client.zcash_verify_sign import check_orchard_spendauth_signature_validity
from application_client.zpq_verify import verify
from ragger.error import ExceptionRAPDU
from v7_withdrawals import save_signatures, withdrawal

from . import test_pczt_ironwood as fixtures
from .test_bonsai import BONSAI_PUBLIC_KEY_0_0
from .test_pczt import _mixed_real_and_dummy_orchard_bundle, _transparent_to_orchard_bundle
from .test_pczt_action_capacity import _heap_probe


@dataclass
class Payment:
    orchard: PcztOrchardBundle | None = None
    ironwood: PcztIronwoodBundle | None = None
    legacy: PcztTransparentInput | None = None
    spend_pq: bool = False
    pay_pq: int = 0
    snapshot: str | None = None

    def send(self, client, key):
        inputs = []
        if self.spend_pq:
            assert key.public_key == BONSAI_PUBLIC_KEY_0_0
            commitment = hashlib.blake2b(b"\x28" + key.public_key + b"\xba", digest_size=32, person=b"ZcashIP273Script").digest()
            inputs.append(
                PcztPqInput(
                    bytes([0x77]) * 32, 1, 0xFFFF_FFFF, PcztPqOutput(1_000_000, commitment), 0, 0, key.public_key, key.tag
                )
            )
        return client.send_pczt(
            pczt_global=fixtures._v7_global(),
            transparent_inputs=[self.legacy] if self.legacy else [],
            transparent_outputs=[],
            orchard_bundle=self.orchard,
            ironwood_bundle=self.ironwood,
            pq_inputs=inputs,
            pq_outputs=[replace(fixtures._V7_PQ_OUTPUT, value=self.pay_pq)] if self.pay_pq else [],
        )


def with_valid_epk(bundle):
    # Common requires a nonidentity ephemeral key even on a zero-value dummy output.
    return replace(bundle, actions=[replace(bundle.actions[0], ephemeral_key=fixtures._DUMMY_EPHEMERAL_KEY)])


def payments():
    orchard = withdrawal("orchard_to_pq")
    # Ironwood permits transfers between addresses when the third flag bit is set.
    ironwood = replace(with_valid_epk(fixtures._valid_ironwood_bundle()), flags=7)
    private = replace(fixtures._ironwood_bundle_with_external_recipient(), flags=7)
    memo = replace(fixtures._ironwood_memo_bundle(), flags=7)
    multiple = replace(private, actions=[ironwood.actions[0], *reversed(private.actions)], value_balance=310_000)
    return {
        "orchard_to_pq": Payment(orchard=orchard, pay_pq=285_000),
        "orchard_change": Payment(orchard=withdrawal("orchard_change"), pay_pq=275_000),
        "ironwood_restricted": Payment(ironwood=withdrawal("ironwood_restricted"), pay_pq=275_000),
        "ironwood_to_pq": Payment(ironwood=ironwood, pay_pq=290_000),
        "legacy_to_ironwood": Payment(
            legacy=fixtures._TRANSPARENT_INPUT_100K,
            ironwood=memo,
            snapshot="test_pczt_ironwood_display_private_transfer_with_memo",
        ),
        "pq_to_ironwood": Payment(spend_pq=True, ironwood=memo, pay_pq=900_000),
        "orchard_to_ironwood": Payment(orchard=orchard, ironwood=replace(fixtures._ironwood_shield_bundle(), flags=7)),
        "private": Payment(ironwood=private, snapshot="test_pczt_ironwood_display_private_transfer_with_change"),
        "padded": Payment(ironwood=multiple, pay_pq=290_000),
        "mixed": Payment(
            orchard=orchard, ironwood=private, legacy=fixtures._transparent_input_300k(), spend_pq=True, pay_pq=1_580_000
        ),
    }


def sign_shielded(client, payment, vector, name):
    for pool, bundle, sign in (
        ("ironwood", payment.ironwood, client.pczt_sign_ironwood),
        ("orchard", payment.orchard, client.pczt_sign_orchard),
    ):
        if bundle:
            signatures = []
            for index, action in reversed(list(enumerate(bundle.actions))):
                # A restricted change action uses the account key even for a zero-value input.
                if action.spend_value or (action.value and not bundle.flags & 4):
                    signature = sign(action_index=index).data
                    digest = bytes.fromhex(vector[pool][index])
                    assert check_orchard_spendauth_signature_validity(action.rk, signature, digest)
                    signatures.append(signature)
            if name in {"orchard_to_pq", "orchard_change", "ironwood_restricted"}:
                save_signatures(name, reversed(signatures))


@pytest.mark.parametrize("name", [*payments(), "mixed_pq_first"])
def test_v7_signatures(backend, scenario_navigator, name, record_property):
    pq_first = name == "mixed_pq_first"
    name = "mixed" if pq_first else name
    payment = payments()[name]
    vector = json.loads(Path(__file__).with_name("v7_digests.json").read_text())[name]
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0) if payment.spend_pq else None
    if payment.legacy:
        public_key, _, _ = unpack_get_public_key_response(client.get_public_key(path=payment.legacy.signing_path).data)

    with payment.send(client, key):
        if payment.snapshot:
            fixtures._review_approve(scenario_navigator, payment.snapshot)
        else:
            fixtures._walk_review(scenario_navigator, True)

    if name == "mixed":
        probe = _heap_probe(client)
        if probe:
            record_property("largest_free_block", probe.largest_free_block)

    if not pq_first:
        sign_shielded(client, payment, vector, name)
    if key:
        signature = sign_pq_input(client, key, 0)
        assert verify(key.public_key, bytes.fromhex(vector["pq"]), signature, b"ZcashT")
    if payment.legacy:
        response = client.pczt_sign_transparent(input_index=0).data
        assert response[-1] == 1
        assert fixtures._ecdsa_signature_is_valid(public_key, response[:-1], bytes.fromhex(vector["legacy"]))
    if pq_first:
        sign_shielded(client, payment, vector, name)


@pytest.mark.parametrize("name", list(payments()))
def test_v7_reject(backend, scenario_navigator, name):
    client = ZcashCommandSender(backend)
    payment = payments()[name]
    key = set_up_key(client, 0, 0) if payment.spend_pq else None
    with pytest.raises(ExceptionRAPDU) as error:
        with payment.send(client, key):
            fixtures._walk_review(scenario_navigator, False)
    assert error.value.status == Errors.SW_DENY


def test_v7_interrupt_pq_signature(backend, scenario_navigator):
    client = ZcashCommandSender(backend)
    with payments()["mixed"].send(client, set_up_key(client, 0, 0)):
        fixtures._walk_review(scenario_navigator, True)
    client.pczt_sign_pq(0)
    with pytest.raises(ExceptionRAPDU) as error:
        client.pczt_sign_orchard()
    assert error.value.status == Errors.SW_BAD_STATE
    with pytest.raises(ExceptionRAPDU) as error:
        client.pczt_sign_pq_next()
    assert error.value.status == Errors.SW_BAD_STATE


@pytest.mark.parametrize("pool", ["orchard", "ironwood"])
@pytest.mark.parametrize("disabled", [1, 2])
def test_v7_reject_disabled_value(backend, pool, disabled):
    # A public input and output cannot make a disabled shielded spend or output valid.
    bundle = withdrawal("orchard_change" if pool == "orchard" else "ironwood_restricted")
    bundle = replace(bundle, flags=bundle.flags & ~disabled)
    payment = Payment(**{pool: bundle}, legacy=fixtures._transparent_input_300k(), pay_pq=560_000)
    with pytest.raises(ExceptionRAPDU) as error:
        with payment.send(ZcashCommandSender(backend), None):
            pass
    assert error.value.status == Errors.SW_INVALID_TRANSACTION


@pytest.mark.parametrize("pool", ["orchard", "ironwood"])
def test_v7_spend_only_allows_dummy_output(backend, scenario_navigator, pool):
    bundle = withdrawal("orchard_to_pq") if pool == "orchard" else with_valid_epk(fixtures._valid_ironwood_bundle())
    bundle = replace(bundle, flags=1 if pool == "orchard" else 5)
    payment = Payment(**{pool: bundle}, pay_pq=285_000)
    client = ZcashCommandSender(backend)
    with payment.send(client, None):
        fixtures._walk_review(scenario_navigator, True)
    sign = client.pczt_sign_orchard if pool == "orchard" else client.pczt_sign_ironwood
    assert len(sign(action_index=0).data) == 64


@pytest.mark.parametrize("missing", ["input", "output"])
def test_v7_missing_side(backend, missing):
    client = ZcashCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as error:
        with client.send_pczt(
            fixtures._v7_global(),
            [] if missing == "input" else [fixtures._transparent_input_300k()],
            [],
            pq_outputs=[replace(fixtures._V7_PQ_OUTPUT, value=0)] if missing == "input" else [],
        ):
            pass
    assert error.value.status == Errors.SW_INVALID_TRANSACTION


@pytest.mark.parametrize("pool", ["orchard", "ironwood"])
def test_v7_reject_cross_address_dummy(backend, scenario_navigator, pool):
    # The old fixtures have valid commitments but pay their dummy output to a different receiver.
    bundle = fixtures._valid_orchard_bundle() if pool == "orchard" else fixtures._valid_ironwood_bundle()
    bundle = with_valid_epk(bundle)
    action = bundle.actions[0]
    assert not bundle.flags & 4 and action.value == 0 and action.recipient != action.spend_recipient
    if pool == "ironwood":
        # The trailer must also catch a mismatch before the last action.
        change = next(a for a in withdrawal("ironwood_restricted").actions if a.value)
        bundle = replace(bundle, actions=[action, change], value_balance=bundle.value_balance - change.value)
    client = ZcashCommandSender(backend)
    payment = Payment(**{pool: bundle}, pay_pq=275_000)
    fixtures.assert_output_refused_at_review(scenario_navigator, payment.send(client, None))
    with pytest.raises(ExceptionRAPDU) as error:
        (client.pczt_sign_orchard if pool == "orchard" else client.pczt_sign_ironwood)(action_index=0)
    assert error.value.status == Errors.SW_CONDITIONS_OF_USE_NOT_SATISFIED


@pytest.mark.parametrize("name", ["orchard_change", "ironwood_restricted"])
@pytest.mark.parametrize("field", ["spend_recipient", "alpha", "spend_rseed"])
def test_v7_reject_wrong_change_spend(backend, scenario_navigator, name, field):
    payment = payments()[name]
    bundle = payment.orchard or payment.ironwood
    change = next(a for a in bundle.actions if a.value)
    original = getattr(change, field)
    setattr(change, field, bytes([original[0] ^ 1]) + original[1:])
    client = ZcashCommandSender(backend)
    fixtures.assert_output_refused_at_review(scenario_navigator, payment.send(client, None))


def test_v7_orchard_external_payment_refused_even_with_positive_balance(backend, scenario_navigator):
    client = ZcashCommandSender(backend)
    bundle = _mixed_real_and_dummy_orchard_bundle()
    send = client.send_pczt(fixtures._v7_global(), [], [], orchard_bundle=bundle, pq_outputs=[fixtures._V7_PQ_OUTPUT])
    fixtures.assert_output_refused_at_review(scenario_navigator, send)


def test_v7_orchard_deposit_refused(backend):
    client = ZcashCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as error:
        with client.send_pczt(
            fixtures._v7_global(), [fixtures._TRANSPARENT_INPUT_100K], [], orchard_bundle=_transparent_to_orchard_bundle()
        ):
            pass
    assert error.value.status == Errors.SW_INVALID_TRANSACTION


@pytest.mark.parametrize(("legacy_count", "pq_count"), [(3, 2), (10, 3), (10, 4)])
def test_v7_shared_review_capacity(backend, scenario_navigator, legacy_count, pq_count):
    """Exercise a large review, a review over the heap budget and one over the label limit."""
    client = ZcashCommandSender(backend)
    send = client.send_pczt(
        fixtures._v7_global(),
        [fixtures._transparent_input_300k()],
        [replace(fixtures._TRANSPARENT_OUTPUT_299K, value=37_000)] * legacy_count,
        orchard_bundle=withdrawal("orchard_to_pq"),
        ironwood_bundle=replace(fixtures._ironwood_memo_bundle(), flags=7),
        pq_outputs=[replace(fixtures._V7_PQ_OUTPUT, value=37_000)] * pq_count,
    )
    if pq_count == 4:
        with pytest.raises(ExceptionRAPDU) as error:
            with send:
                pass
        assert error.value.status == Errors.SW_INVALID_TRANSACTION
    elif legacy_count == 10:
        fixtures.assert_output_refused_at_review(scenario_navigator, send)
    else:
        with send:
            fixtures._walk_review(scenario_navigator, True)
        assert len(client.pczt_sign_orchard().data) == 64
        assert client.pczt_sign_transparent(input_index=0).data[-1] == 1


if __name__ == "__main__":
    # Export only the public fields that Common needs to compute the reference digests.
    def effects(bundle):
        if not bundle:
            return None
        fields = asdict(bundle)
        names = ("cv_net", "nullifier", "rk", "cmx", "ephemeral_key", "enc_ciphertext", "out_ciphertext")
        fields["actions"] = [{k: action[k] for k in names} for action in fields["actions"]]
        return fields

    cases = {}
    for name, payment in {**payments(), "testnet": Payment(orchard=withdrawal("testnet"), pay_pq=285_000)}.items():
        legacy = payment.legacy
        cases[name] = {
            "transparent_inputs": [
                dict(
                    txid=legacy.prevout_txid,
                    index=legacy.prevout_index,
                    value=legacy.value,
                    script=legacy.script_pubkey,
                    sequence=int.from_bytes(legacy.sequence, "little"),
                )
            ]
            if legacy
            else [],
            "transparent_outputs": [],
            "pq_key": BONSAI_PUBLIC_KEY_0_0 if payment.spend_pq else None,
            "pq_payment": (payment.pay_pq, fixtures._V7_PQ_OUTPUT.commitment) if payment.pay_pq else None,
            "orchard": effects(payment.orchard),
            "ironwood": effects(payment.ironwood),
        }
    print(json.dumps(cases, default=bytes.hex))
