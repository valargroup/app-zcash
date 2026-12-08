"""Bonsai keys and PQ signatures on mainnet. The testnet suite covers the refusals."""

import hashlib

from application_client.pczt import PcztGlobal, PcztPqInput, PcztPqOutput, PcztTransparentOutput
from application_client.zcash_bonsai import set_up_key, sign_pq_input
from application_client.zcash_command_sender import ZcashCommandSender
from application_client.zpq_verify import verify
from ragger.navigator import NavigateWithScenario
from ragger.navigator.navigation_scenario import NavigationScenarioData, UseCase

# The Speculos seed's mainnet Bonsai keys, from the wallet's derivation (`tests/testnet-vectors 133`).
BONSAI_PUBLIC_KEY_0_0 = bytes.fromhex("20d1b9c3c2efd4270c5df6ae24678ee254d287ca879768499e79c18ecad94e923ec989d6d9e3c92d")
BONSAI_PUBLIC_KEY_1_0 = bytes.fromhex("494a20ecc646e9c0f4cfb9985605c2ef393afdf64642b1f3703877efda34c56a08343605c2623d28")
# From tests/sighash-vectors: spends a 1,000,000 coin of key (0, 0), paying all but 10,000 to `42` x 20.
_NU8_V7_MAINNET_PQ_SPEND_SIGHASH = bytes.fromhex("1b7032d01c3ede1f84203f55f56b10e94e401a46180461de31a9c58267c281fa")
V7_GLOBAL = PcztGlobal(tx_version=7, version_group_id=0x8787A320, consensus_branch_id=0x42E13092)
PQ_COIN_VALUE = 1_000_000
FEE = 10_000


def _pq_message(context: bytes, digest: bytes) -> bytes:
    return bytes([len(context)]) + context + digest


def test_bonsai_mainnet_keys_match_wallet(backend):
    client = ZcashCommandSender(backend)
    assert set_up_key(client, 0, 0).public_key == BONSAI_PUBLIC_KEY_0_0
    assert set_up_key(client, 1, 0).public_key == BONSAI_PUBLIC_KEY_1_0


def test_pq_spend_signs_on_mainnet(backend, scenario_navigator: NavigateWithScenario):
    client = ZcashCommandSender(backend)
    key = set_up_key(client, 0, 0)
    pq_input = PcztPqInput(
        prevout_txid=bytes([0x77] * 32),
        prevout_index=1,
        sequence=0xFFFF_FFFF,
        coin=PcztPqOutput(
            value=PQ_COIN_VALUE,
            commitment=hashlib.sha256(bytes([len(key.public_key)]) + key.public_key + b"\xba").digest(),
        ),
        account=0,
        index=0,
        public_key=key.public_key,
        tag=key.tag,
    )
    payment = PcztTransparentOutput(
        value=PQ_COIN_VALUE - FEE, script_pubkey=bytes.fromhex("76a914" + "42" * 20 + "88ac")
    )

    with client.send_pczt(V7_GLOBAL, [], [payment], pq_inputs=[pq_input], pq_outputs=[]):
        scenario = NavigationScenarioData(
            scenario_navigator.device, scenario_navigator.backend, UseCase.TX_REVIEW, True
        )
        if scenario_navigator.device.touchable:
            scenario.validation = scenario.validation[:-1]
        scenario_navigator.navigator.navigate_until_text(
            navigate_instruction=scenario.navigation,
            validation_instructions=scenario.validation,
            text=scenario.pattern,
            screen_change_after_last_instruction=False,
        )

    signature = sign_pq_input(client, key, 0)
    digest = _NU8_V7_MAINNET_PQ_SPEND_SIGHASH
    assert verify(key.public_key, _pq_message(b"ZCASH/PQ/OUT/main\x00\x01", digest), signature)
    assert not verify(key.public_key, _pq_message(b"ZCASH/PQ/OUT/test\x00\x01", digest), signature)
