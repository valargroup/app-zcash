"""Bonsai key setup against keys the software wallet derives from the same seed."""

import pytest
from application_client.zcash_bonsai import set_up_key
from application_client.zcash_command_sender import Errors, ZcashCommandSender
from ragger.error import ExceptionRAPDU

from .testnet_vectors import BONSAI_PUBLIC_KEY_0_0, BONSAI_PUBLIC_KEY_0_1, BONSAI_PUBLIC_KEY_1_0

FIRST_REFUSED_INDEX = 0x7FFF_FFFF


def test_bonsai_keys_match_wallet(backend):
    client = ZcashCommandSender(backend)

    first = set_up_key(client, 0, 0)
    assert first.public_key == BONSAI_PUBLIC_KEY_0_0
    assert set_up_key(client, 0, 0).tag == first.tag

    second = set_up_key(client, 0, 1)
    assert second.public_key == BONSAI_PUBLIC_KEY_0_1
    assert second.tag != first.tag

    assert set_up_key(client, 1, 0).public_key == BONSAI_PUBLIC_KEY_1_0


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

    # A failed command drops the setup, so the leaves can't continue from it.
    with pytest.raises(ExceptionRAPDU):
        client.bonsai_key_setup(0, FIRST_REFUSED_INDEX)
    with pytest.raises(ExceptionRAPDU) as e:
        client.bonsai_top_leaves()
    assert e.value.status == Errors.SW_BAD_STATE


@pytest.mark.parametrize("account, index", [(0, FIRST_REFUSED_INDEX), (0x8000_0000, 0)])
def test_bonsai_key_out_of_range(backend, account, index):
    with pytest.raises(ExceptionRAPDU) as e:
        ZcashCommandSender(backend).bonsai_key_setup(account, index)
    assert e.value.status == Errors.SW_INVALID_TRANSACTION


def test_bonsai_key_setup_length(backend):
    with pytest.raises(ExceptionRAPDU) as e:
        backend.exchange(cla=0xE0, ins=0x60, p1=0, p2=0, data=bytes(7))
    assert e.value.status == Errors.SW_APP_WRONG_APDU_LENGTH
