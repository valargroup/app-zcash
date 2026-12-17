"""V7 signatures checked against Zakura Common, including every real shielded spend."""

import hashlib
import json
import re
from dataclasses import asdict, dataclass, replace
from pathlib import Path

import pytest
from application_client.pczt import (
    PcztIronwoodBundle,
    PcztOrchardBundle,
    PcztPqInput,
    PcztPqOutput,
    PcztTransparentInput,
    PqChangeKey,
)
from application_client.zcash_bonsai import export_first_key, set_up_key, sign_pq_input
from application_client.zcash_command_sender import Errors, ZcashCommandSender
from application_client.zcash_response_unpacker import unpack_get_public_key_response
from application_client.zcash_utils import ripemd160
from application_client.zcash_verify_sign import check_orchard_spendauth_signature_validity
from application_client.zpq_verify import verify
from ragger.backend import SpeculosBackend
from ragger.error import ExceptionRAPDU
from v7_withdrawals import legacy_script, save_signatures, withdrawal

from . import test_pczt_ironwood as fixtures
from .test_bonsai import BONSAI_PUBLIC_KEY_0_0
from .test_pczt import _mixed_real_and_dummy_orchard_bundle, _transparent_to_orchard_bundle
from .test_pczt_action_capacity import _heap_probe


def vectors():
    return json.loads(Path(__file__).with_name("v7_digests.json").read_text())


@dataclass
class Payment:
    orchard: PcztOrchardBundle | None = None
    ironwood: PcztIronwoodBundle | None = None
    legacy: PcztTransparentInput | None = None
    spend_pq: bool = False
    pay_pq: int = 0

    def send(self, client, key):
        return client.send_pczt(
            pczt_global=fixtures._v7_global(),
            transparent_inputs=[self.legacy] if self.legacy else [],
            transparent_outputs=[],
            orchard_bundle=self.orchard,
            ironwood_bundle=self.ironwood,
            pq_inputs=[pq_input(key)] if self.spend_pq else [],
            pq_outputs=[replace(fixtures._V7_PQ_OUTPUT, value=self.pay_pq)] if self.pay_pq else [],
        )


def pq_input(key):
    assert key.public_key == BONSAI_PUBLIC_KEY_0_0
    commitment = hashlib.blake2b(b"\x28" + key.public_key + b"\xba", digest_size=32, person=b"ZcashIP273Script").digest()
    return PcztPqInput(bytes([0x77]) * 32, 1, 0xFFFF_FFFF, PcztPqOutput(1_000_000, commitment), 0, 0, key.public_key, key.tag)


def with_valid_epk(bundle):
    # Common requires a nonidentity ephemeral key even on a zero-value dummy output.
    return replace(bundle, actions=[replace(bundle.actions[0], ephemeral_key=fixtures._DUMMY_EPHEMERAL_KEY)])


def payment_cases():
    orchard = withdrawal("orchard_to_pq")
    # The spent P2PKH coin must pay the emulator key at m/44'/133'/0'/0/0.
    legacy = replace(
        fixtures._transparent_input_300k(),
        script_pubkey=bytes.fromhex("76a91419650e98310b2cc27f00a9d0c4580386553da2e488ac"),
    )
    private = withdrawal("private")
    return {
        "orchard_to_pq": Payment(orchard=orchard),
        "orchard_change": Payment(orchard=withdrawal("orchard_change")),
        "ironwood_restricted": Payment(ironwood=withdrawal("ironwood_restricted")),
        "ironwood_to_pq": Payment(ironwood=withdrawal("ironwood_to_pq")),
        "legacy_to_ironwood": Payment(legacy=legacy, ironwood=withdrawal("legacy_to_ironwood")),
        "pq_to_ironwood": Payment(spend_pq=True, ironwood=withdrawal("pq_to_ironwood")),
        "orchard_to_ironwood": Payment(orchard=orchard, ironwood=withdrawal("orchard_to_ironwood")),
        "private": Payment(ironwood=private),
        "padded": Payment(ironwood=withdrawal("padded")),
        "mixed": Payment(orchard=orchard, ironwood=private, legacy=legacy, spend_pq=True),
    }


def payments():
    # Common sends the balance left after the conventional fee to the PQ receiver.
    expected = vectors()
    return {name: replace(case, pay_pq=expected[name]["pq_amount"]) for name, case in payment_cases().items()}


def amount(value):
    return f"{value // 100_000_000}.{value % 100_000_000:08d} ZEC"


def check_touch_review(pages, vector):
    # The same fields wrap at different widths on Stax, Flex and Apex P.
    # Keep the order and every character, dropping only navigation and line breaks.
    fields = []
    for index, page in enumerate(pages, 1):
        assert f"{index} of {len(pages)}" in page
        if 1 < index < len(pages):
            fields.extend(page[: page.index("Reject")])
    assert "Hold to sign" in pages[-1]

    expected = []
    for index, output in enumerate(vector["review"], 1):
        label = f"Output #{index}"
        # These vectors contain only single-receiver Ironwood and PQ transparent addresses.
        private = output["address"].startswith("u1")
        expected.extend([f"{label} amount", amount(output["amount"]), f"{label} privacy"])
        expected.append("Private (shielded)" if private else "Public (transparent)")
        if private:
            expected.extend([f"{label} warning", "This address cannot be checked against the one you entered"])
        expected.extend([f"{label} address", output["address"]])
        if private:
            expected.extend([f"{label} memo", "Invoice"])
    expected.extend(["Fees", amount(vector["fee"]), "Expiry height", "Never expires"])
    assert "".join(fields) == "".join(expected)


def check_nano_review(pages, vector):
    # Nano splits each address across numbered pages and wraps it at word boundaries.
    assert [page for page in pages if page.startswith("Fees ")] == [f"Fees {amount(vector['fee'])}"]
    amounts = [page for page in pages if " amount " in page]
    assert amounts == [f"Output #{i} amount {amount(o['amount'])}" for i, o in enumerate(vector["review"], 1)]
    # The title is truncated differently on successive pages. Use the page numbers.
    addresses = []
    for page in pages:
        match = re.fullmatch(r"Output.* \((\d+)/(\d+)\) (.+)", page)
        if match:
            if match[1] == "1":
                addresses.append("")
            addresses[-1] += match[3].replace(" ", "")
    assert addresses == [output["address"] for output in vector["review"]]
    if any(output["address"].startswith("u1") for output in vector["review"]):
        assert "Output #1 memo Invoice" in pages


def capture_review(backend, monkeypatch, touch, vector):
    pages = []
    compare = backend.compare_screen_with_text

    def read_page(pattern):
        events = backend.get_current_screen_content()["events"]
        text = [event["text"] for event in events]
        if touch:
            # Ignore the pre-review warning and the home screen while waiting for review.
            if not any(re.fullmatch(r"\d+ of \d+", item) for item in text):
                return compare(pattern)
            page = text
        else:
            page = " ".join(" ".join(text).split())
        if not pages or pages[-1] != page:
            pages.append(page)
            if touch and "Hold to sign" in page:
                check_touch_review(pages, vector)
        return compare(pattern)

    monkeypatch.setattr(backend, "compare_screen_with_text", read_page)
    return pages


def sign_shielded(client, payment, vector, authorizations):
    for pool, bundle, sign in (
        ("ironwood", payment.ironwood, client.pczt_sign_ironwood),
        ("orchard", payment.orchard, client.pczt_sign_orchard),
    ):
        if bundle:
            signatures = [None] * len(bundle.actions)
            for index, action in reversed(list(enumerate(bundle.actions))):
                # A restricted change action uses the account key even for a zero-value input.
                if action.spend_value or (action.value and not bundle.flags & 4):
                    signature = sign(action_index=index).data
                    digest = bytes.fromhex(vector[pool][index])
                    assert check_orchard_spendauth_signature_validity(action.rk, signature, digest)
                    signatures[index] = signature.hex()
            authorizations[pool] = signatures


@pytest.mark.parametrize("name", [*payment_cases(), "mixed_pq_first"])
def test_v7_signatures(backend, scenario_navigator, name, record_property, monkeypatch):
    pq_first = name == "mixed_pq_first"
    name = "mixed" if pq_first else name
    payment = payments()[name]
    vector = vectors()[name]
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0) if payment.spend_pq else None
    if payment.legacy:
        public_key, _, _ = unpack_get_public_key_response(client.get_public_key(path=payment.legacy.signing_path).data)

    touch = scenario_navigator.device.touchable
    pages = capture_review(backend, monkeypatch, touch, vector) if isinstance(backend, SpeculosBackend) else None
    snapshot_cases = {"mixed", "pq_to_ironwood", "orchard_to_ironwood", "orchard_to_pq", "orchard_change"}
    with payment.send(client, key):
        if touch and not pq_first and name in snapshot_cases:
            fixtures._review_approve(scenario_navigator, f"test_v7_{name}")
        else:
            fixtures._walk_review(scenario_navigator, True)
    if pages is not None:
        if touch:
            assert pages and "Hold to sign" in pages[-1]
        else:
            check_nano_review(pages, vector)

    if name == "mixed":
        probe = _heap_probe(client)
        if probe:
            record_property("largest_free_block", probe.largest_free_block)

    authorizations = {}
    if not pq_first:
        sign_shielded(client, payment, vector, authorizations)
    if key:
        signature = sign_pq_input(client, key, 0)
        authorizations["pq"] = signature.hex()
        assert verify(key.public_key, bytes.fromhex(vector["pq"]), signature, b"ZcashT")
    if payment.legacy:
        response = client.pczt_sign_transparent(input_index=0).data
        assert response[-1] == 1
        compressed = bytes([2 + (public_key[-1] & 1)]) + public_key[1:33]
        assert payment.legacy.script_pubkey == b"\x76\xa9\x14" + ripemd160(hashlib.sha256(compressed).digest()) + b"\x88\xac"
        authorizations["legacy"] = legacy_script(response, compressed)
        assert fixtures._ecdsa_signature_is_valid(public_key, response[:-1], bytes.fromhex(vector["legacy"]))
    if pq_first:
        sign_shielded(client, payment, vector, authorizations)
    save_signatures(name, authorizations)


@pytest.mark.parametrize("name", list(payment_cases()))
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


@pytest.mark.parametrize("pool", ["orchard", "ironwood"])
def test_v7_shielded_and_pq_change_refused_at_review(backend, scenario_navigator, pool):
    """PQ change arrives after the shielded actions. A conflict must still wait for review."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    pq = pq_input(key)
    bundle = withdrawal("orchard_change" if pool == "orchard" else "ironwood_restricted")
    change = replace(pq.coin, value=pq.coin.value + bundle.value_balance - 265_000)
    send = client.send_pczt(fixtures._v7_global(), [], [], **{f"{pool}_bundle": bundle}, pq_inputs=[pq], pq_outputs=[change])
    fixtures.assert_output_refused_at_review(scenario_navigator, send)


@pytest.mark.parametrize("with_change", [False, True])
def test_v7_shield_32_pq_inputs(backend, scenario_navigator, with_change):
    """The Nano must have room to sign after reviewing the Ironwood deposit."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    pq = pq_input(key)
    bundle = withdrawal("pq_to_ironwood")
    change = 100_000 if with_change else 0
    # Pay the note and change out of the first coin, plus the fee for each input.
    inputs = [
        replace(pq, prevout_index=i, coin=replace(pq.coin, value=250_000 + (change - bundle.value_balance if i == 0 else 0)))
        for i in range(32)
    ]
    outputs = []
    if with_change:
        origin = PqChangeKey(0, 0, key.public_key, key.tag)
        outputs.append(replace(pq.coin, value=change, change_key=origin))
    with client.send_pczt(fixtures._v7_global(), [], [], ironwood_bundle=bundle, pq_inputs=inputs, pq_outputs=outputs):
        fixtures._walk_review(scenario_navigator, True)
    for index in reversed(range(len(inputs))):
        assert len(sign_pq_input(client, key, index)) == 7812


@pytest.mark.parametrize("legacy_count", [22, 23, 32])
def test_v7_nano_signing_capacity(backend, scenario_navigator, legacy_count, record_property):
    """The Nano must refuse a mixed payment when review leaves too little memory to sign."""
    if scenario_navigator.device.touchable:
        pytest.skip("Nano heap boundary")
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    check_nano_capacity(client, key, scenario_navigator, legacy_count, record_property)


@pytest.mark.parametrize("repeat", [False, True], ids=["once", "after-interruption"])
def test_v7_nano_signing_after_export(backend, scenario_navigator, repeat, record_property):
    if scenario_navigator.device.touchable:
        pytest.skip("Nano heap boundary")
    client = ZcashCommandSender(backend)
    if repeat:
        export_first_key(client)
        client.bonsai_key_setup(0, 1)
        client.get_version()
        backend.wait_for_home_screen()
    key = export_first_key(client)
    check_nano_capacity(client, key, scenario_navigator, 22, record_property)


def check_nano_capacity(client, key, scenario_navigator, legacy_count, record_property):
    payment = payments()["mixed"]
    pq = pq_input(key)
    pq_count = 8
    # Leave 50 additional logical actions per extra PQ spend and one per legacy spend.
    paid = payment.pay_pq + (legacy_count - 1) * (payment.legacy.value - 5_000) + (pq_count - 1) * (pq.coin.value - 250_000)
    send = client.send_pczt(
        fixtures._v7_global(),
        [replace(payment.legacy, prevout_index=i) for i in range(legacy_count)],
        [],
        orchard_bundle=payment.orchard,
        ironwood_bundle=payment.ironwood,
        pq_inputs=[replace(pq, prevout_index=i) for i in range(pq_count)],
        pq_outputs=[replace(fixtures._V7_PQ_OUTPUT, value=paid)],
    )
    if legacy_count == 32:
        fixtures.assert_output_refused_at_review(scenario_navigator, send)
        return
    with send:
        fixtures._walk_review(scenario_navigator, True)
    probe = _heap_probe(client)
    if probe:
        record_property("largest_free_block", probe.largest_free_block)
    assert len(client.pczt_sign_orchard().data) == 64
    assert len(client.pczt_sign_ironwood().data) == 64
    assert client.pczt_sign_transparent(input_index=legacy_count - 1).data[-1] == 1
    assert len(sign_pq_input(client, key, pq_count - 1)) == 7812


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
        names = ("recipient", "value", "cv_net", "nullifier", "rk", "cmx", "ephemeral_key", "enc_ciphertext", "out_ciphertext")
        fields["actions"] = [{k: action[k] for k in names} for action in fields["actions"]]
        return fields

    cases = {}
    shielded_only_outputs = {"legacy_to_ironwood", "private", "orchard_to_ironwood"}
    for name, payment in {**payment_cases(), "testnet": Payment(orchard=withdrawal("testnet"))}.items():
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
            "pq_commitment": None if name in shielded_only_outputs else fixtures._V7_PQ_OUTPUT.commitment,
            "orchard": effects(payment.orchard),
            "ironwood": effects(payment.ironwood),
        }
    print(json.dumps(cases, default=bytes.hex))
