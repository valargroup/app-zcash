"""Bonsai keys and PQ signatures on mainnet. The testnet suite covers the refusals."""

import hashlib

from application_client.pczt import PcztGlobal, PcztPqInput, PcztPqOutput, PcztTransparentOutput
from application_client.zcash_bonsai import set_up_key, sign_pq_input
from application_client.zcash_command_sender import ZcashCommandSender
from application_client.zpq_verify import verify
from ragger.navigator import NavigateWithScenario
from ragger.navigator.navigation_scenario import NavigationScenarioData, UseCase
from v7_withdrawals import save_signatures

# The Speculos seed's mainnet Bonsai keys, from the wallet's derivation (`tests/bonsai-vectors`).
BONSAI_PUBLIC_KEY_0_0 = bytes.fromhex("a18af14606efec5d15950c5cf9f02a46cbddfdb6c2a9ddc132d000c5701b0c709f498076147efe56")
BONSAI_PUBLIC_KEY_1_0 = bytes.fromhex("e44d82e5cd36e82b2eb448c37f405e02abdb092f942b35b4ec825133ccfdea20f7bacea98205ad78")
# From tests/bonsai-vectors: spends a 1,000,000 coin of key (0, 0), paying all but the conventional fee to `42` x 20.
_NU8_V7_MAINNET_PQ_SPEND_SIGHASH = bytes.fromhex("6c46a9dd3bfa94296f1392c65f38337086b07f76ec8fe9d4d18dec501710fbb5")
V7_GLOBAL = PcztGlobal(tx_version=7, version_group_id=0x8787A320, consensus_branch_id=0x42E13092)
PQ_COIN_VALUE = 1_000_000
FEE = 250_000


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
            commitment=hashlib.blake2b(
                bytes([len(key.public_key)]) + key.public_key + b"\xba", digest_size=32, person=b"ZcashIP273Script"
            ).digest(),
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
    assert verify(key.public_key, digest, signature, b"ZcashT")
    save_signatures("mainnet_pq", {"pq": signature.hex()})
