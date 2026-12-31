"""Bonsai key setup against keys the software wallet derives from the same seed."""

import hashlib
from dataclasses import replace

import pytest
from application_client.pczt import PcztGlobal, PcztPqOutput, PcztTransparentInput, PcztTransparentOutput, PqChangeKey
from application_client.zcash_bonsai import BonsaiKey, set_up_key
from application_client.zcash_command_sender import Errors, ZcashCommandSender
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavigateWithScenario

from .helpers import p2pkh_script, review_approve
from .testnet_vectors import (
    BONSAI_PUBLIC_KEY_0_0,
    BONSAI_PUBLIC_KEY_0_1,
    BONSAI_PUBLIC_KEY_0_2147483646,
    BONSAI_PUBLIC_KEY_0_2147483647,
    BONSAI_PUBLIC_KEY_1_0,
)

FIRST_REFUSED_INDEX = 0x8000_0000
V7_GLOBAL = PcztGlobal(tx_version=7, version_group_id=0x8787A320, consensus_branch_id=0x42E13092, coin_type=1)
LEGACY_VALUE = 81_630_485
CHANGE_VALUE = 400_000
FEE = 10_000


def _commitment(key: BonsaiKey) -> bytes:
    """The commitment of `key`'s single-key script."""
    return hashlib.blake2b(
        bytes([len(key.public_key)]) + key.public_key + b"\xba", digest_size=32, person=b"ZcashIP273Script"
    ).digest()


def _change(key: BonsaiKey, account: int, index: int, pays: BonsaiKey | None = None) -> PcztPqOutput:
    """`CHANGE_VALUE` back to `key`, which is key `index` of `account`. The coin pays `pays` instead
    when given."""
    return PcztPqOutput(
        value=CHANGE_VALUE,
        commitment=_commitment(pays or key),
        change_key=PqChangeKey(account=account, index=index, public_key=key.public_key, tag=key.tag),
    )


def _send_with_change(client: ZcashCommandSender, change: PcztPqOutput):
    """A legacy coin of `m/44'/1'/0'/0/2` paying `42` x 20 and returning `change`."""
    legacy_input = PcztTransparentInput(
        prevout_txid=bytes.fromhex("58854aa4e2e3b82aa2040c0bc3a6dc9b8ac6acb5e15bf0cfeacd09e77249c18a"),
        prevout_index=0,
        value=LEGACY_VALUE,
        script_pubkey=p2pkh_script(bytes.fromhex("26c680ec6ac9c0ed760177f92096f1c5571b72ef")),
        sequence=bytes(4),
        signing_path="m/44'/1'/0'/0/2",
    )
    payment = PcztTransparentOutput(
        value=LEGACY_VALUE - FEE - CHANGE_VALUE, script_pubkey=p2pkh_script(bytes([0x42] * 20))
    )
    return client.send_pczt(V7_GLOBAL, [legacy_input], [payment], pq_outputs=[change])


def test_bonsai_keys_match_wallet(backend):
    client = ZcashCommandSender(backend)

    first = set_up_key(client, 0, 0)
    assert first.public_key == BONSAI_PUBLIC_KEY_0_0
    assert set_up_key(client, 0, 0).tag == first.tag

    second = set_up_key(client, 0, 1)
    assert second.public_key == BONSAI_PUBLIC_KEY_0_1
    assert second.tag != first.tag

    assert set_up_key(client, 1, 0).public_key == BONSAI_PUBLIC_KEY_1_0


@pytest.mark.parametrize(
    "index, expected_key",
    [(0x7FFF_FFFE, BONSAI_PUBLIC_KEY_0_2147483646), (0x7FFF_FFFF, BONSAI_PUBLIC_KEY_0_2147483647)],
)
def test_bonsai_last_two_indices_match_wallet(backend, index, expected_key):
    assert set_up_key(ZcashCommandSender(backend), 0, index).public_key == expected_key


def test_bonsai_commands_out_of_order(backend):
    client = ZcashCommandSender(backend)

    for command in (client.bonsai_top_leaves, client.bonsai_key):
        with pytest.raises(ExceptionRAPDU) as e:
            command()
        assert e.value.status == Errors.SW_BAD_STATE

    client.bonsai_key_setup(0, 0)
    with pytest.raises(ExceptionRAPDU) as e:
        client.bonsai_key()
    assert e.value.status == Errors.SW_BAD_STATE

    # A failed setup command drops the setup, so the leaves can't continue from it.
    with pytest.raises(ExceptionRAPDU):
        client.bonsai_key_setup(0, FIRST_REFUSED_INDEX)
    with pytest.raises(ExceptionRAPDU) as e:
        client.bonsai_top_leaves()
    assert e.value.status == Errors.SW_BAD_STATE


@pytest.mark.parametrize("account, index", [(0, FIRST_REFUSED_INDEX), (0, 0xFFFF_FFFF), (0x8000_0000, 0)])
def test_bonsai_key_out_of_range(backend, account, index):
    with pytest.raises(ExceptionRAPDU) as e:
        ZcashCommandSender(backend).bonsai_key_setup(account, index)
    assert e.value.status == Errors.SW_INVALID_TRANSACTION


def test_bonsai_key_setup_length(backend):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=0xE0, ins=0x60, p1=0, p2=0, data=bytes(7))
    assert e.value.status == Errors.SW_APP_WRONG_APDU_LENGTH


def test_pq_change_is_shown_with_its_account(backend, scenario_navigator: NavigateWithScenario):
    """Change to the device's key (0, 1) is accepted and shown with its account beside its address."""
    client = ZcashCommandSender(backend)
    change_key = set_up_key(client, 0, 1)

    with _send_with_change(client, _change(change_key, 0, 1)):
        review_approve(scenario_navigator, "test_pq_change_is_shown_with_its_account")

    assert client.pczt_sign_transparent(input_index=0).status == 0x9000


@pytest.mark.parametrize(
    "change",
    [
        lambda key, other: replace(_change(key, 0, 1), change_key=PqChangeKey(0, 1, key.public_key, bytes(32))),
        lambda key, other: _change(key, 0, 1, pays=other),
    ],
    ids=["bad_tag", "pays_another_key"],
)
def test_pq_change_not_ours_refused(backend, change):
    client = ZcashCommandSender(backend)
    other_key = set_up_key(client, 0, 0)
    change_key = set_up_key(client, 0, 1)

    with pytest.raises(ExceptionRAPDU) as e:
        with _send_with_change(client, change(change_key, other_key)):
            pass
    assert e.value.status == Errors.SW_INVALID_TRANSACTION
