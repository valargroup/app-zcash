"""Bonsai keys and PQ signatures on mainnet. The testnet suite covers the refusals."""

import hashlib

from application_client.pczt import PcztGlobal, PcztPqInput, PcztPqOutput, PcztTransparentOutput
from application_client.zcash_bonsai import set_up_key, sign_pq_input
from application_client.zcash_command_sender import ZcashCommandSender
from application_client.zpq_verify import verify
from ragger.navigator import NavigateWithScenario
from ragger.navigator.navigation_scenario import NavigationScenarioData, UseCase

# The Speculos seed's mainnet Bonsai keys, from the wallet's derivation (`tests/testnet-vectors 133`).
BONSAI_PUBLIC_KEY_0_0 = bytes.fromhex("3cb9d3e3e8bc749486957b194c794c3a1bd08608fce5ff5a6d0f472fec357aa581cb010d791507b6")
BONSAI_PUBLIC_KEY_1_0 = bytes.fromhex("5c638322951266f8920a3c0c923b341fc2685e8090201774ff7721d9443cbf951825d7681625ffc5")
# From tests/sighash-vectors: spends a 1,000,000 coin of key (0, 0), paying all but 10,000 to `42` x 20.
_NU8_V7_MAINNET_PQ_SPEND_SIGHASH = bytes.fromhex("7ebf06dcb6d793f7e5a943befa93eb9e926c83cbbccae1d4aaf60e5e3409192b")
V7_GLOBAL = PcztGlobal(tx_version=7, version_group_id=0xFFFFFFF7, consensus_branch_id=0x42E13092)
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
