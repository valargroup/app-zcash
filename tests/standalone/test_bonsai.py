"""Bonsai keys on mainnet. The testnet suite covers the refusals."""

from application_client.zcash_bonsai import set_up_key
from application_client.zcash_command_sender import ZcashCommandSender

# The Speculos seed's mainnet Bonsai keys, from the wallet's derivation (`tests/bonsai-vectors`).
BONSAI_PUBLIC_KEY_0_0 = bytes.fromhex("a18af14606efec5d15950c5cf9f02a46cbddfdb6c2a9ddc132d000c5701b0c709f498076147efe56")
BONSAI_PUBLIC_KEY_1_0 = bytes.fromhex("e44d82e5cd36e82b2eb448c37f405e02abdb092f942b35b4ec825133ccfdea20f7bacea98205ad78")


def test_bonsai_mainnet_keys_match_wallet(backend):
    client = ZcashCommandSender(backend)
    assert set_up_key(client, 0, 0).public_key == BONSAI_PUBLIC_KEY_0_0
    assert set_up_key(client, 1, 0).public_key == BONSAI_PUBLIC_KEY_1_0
