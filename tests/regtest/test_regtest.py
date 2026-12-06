"""The Regtest build against the wallet's Regtest keys, signing context and PQ addresses."""

from application_client.pczt import PcztPqOutput
from application_client.zcash_bonsai import set_up_key, sign_pq_input
from application_client.zcash_command_sender import GetShieldedAddressMode, GetVkMode, ZcashCommandSender
from application_client.zcash_response_unpacker import unpack_len_prefixed_utf8_response
from application_client.zpq_verify import verify
from ragger.navigator import NavigateWithScenario
from testnet.helpers import review_approve
from testnet.test_bonsai_signing_testnet import (
    FEE,
    PQ_COIN_VALUE,
    V7_GLOBAL,
    _payment,
    _pq_input,
)
from testnet.test_shielded_testnet import _approve_ufvk

from .regtest_vectors import (
    BONSAI_PUBLIC_KEY_0_0,
    BONSAI_PUBLIC_KEY_0_1,
    BONSAI_PUBLIC_KEY_1_0,
    UADDRESS_ACCOUNT_0,
    UFVK_ACCOUNT_0,
)

REGTEST_CONTEXT = b"ZCASH/PQ/OUT/regtest\x00\x01"
# Computed by tests/sighash-vectors: the testnet PQ spend, spending a coin of the Regtest key (0, 0).
_NU8_V7_REGTEST_PQ_SPEND_SIGHASH = bytes.fromhex("a43856ab0dc92786c3566e174fd0cabb5d6632d5b871a405404d845eebb1f092")


def test_get_ufvk_regtest(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)

    with client.get_vk_with_confirmation(
        path="m/32'/1'/0'",
        transparent_path="m/44'/1'/0'",
        mode=GetVkMode.UFVK,
        navigate=lambda: _approve_ufvk(scenario_navigator),
    ) as response:
        response = response.data

    assert unpack_len_prefixed_utf8_response(response) == UFVK_ACCOUNT_0


def test_get_orchard_uaddress_regtest(backend):
    response = (
        ZcashCommandSender(backend)
        .get_shielded_address(path="m/32'/1'/0'", transparent_path="m/44'/1'/0'/0/0", mode=GetShieldedAddressMode.UADDRESS)
        .data
    )

    assert unpack_len_prefixed_utf8_response(response) == UADDRESS_ACCOUNT_0


def test_bonsai_keys_match_wallet_regtest(backend):
    """Regtest keys differ from the testnet ones under the same coin type: the network is in the path."""
    client = ZcashCommandSender(backend)

    assert set_up_key(client, 0, 0).public_key == BONSAI_PUBLIC_KEY_0_0
    assert set_up_key(client, 0, 1).public_key == BONSAI_PUBLIC_KEY_0_1
    assert set_up_key(client, 1, 0).public_key == BONSAI_PUBLIC_KEY_1_0


def test_pq_spend_signs_regtest(backend, scenario_navigator: NavigateWithScenario):
    """The testnet spend again, of the Regtest key's coin, signed under the Regtest context."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)

    with client.send_pczt(V7_GLOBAL, [], [_payment(False)], pq_inputs=[_pq_input(key)], pq_outputs=[]):
        review_approve(scenario_navigator, None, compare=False)

    signature = sign_pq_input(client, key, 0)
    assert verify(key.public_key, bytes([len(REGTEST_CONTEXT)]) + REGTEST_CONTEXT + _NU8_V7_REGTEST_PQ_SPEND_SIGHASH, signature)


def test_pq_payment_shows_regtest_address(backend, scenario_navigator: NavigateWithScenario):
    """The review shows the PQ payment as a `turegtest` address. The commitment is Common's
    `pq_only` UA vector, which encodes as `tu1yweadkt6...` on Mainnet."""
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    payment = PcztPqOutput(value=PQ_COIN_VALUE - FEE, commitment=bytes(range(0x20, 0x40)))

    with client.send_pczt(V7_GLOBAL, [], [], pq_inputs=[_pq_input(key)], pq_outputs=[payment]):
        review_approve(scenario_navigator, "test_pq_payment_shows_regtest_address")
