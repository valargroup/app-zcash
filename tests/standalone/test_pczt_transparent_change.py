"""Transparent change of a shielded spend is shown on the review, never hidden as change."""

import hashlib

import pytest
from application_client.pczt import PcztGlobal, PcztIronwoodBundle, PcztOrchardBundle, PcztTransparentOutput
from application_client.zcash_command_sender import Errors, ZcashCommandSender
from application_client.zcash_utils import ripemd160
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavigateWithScenario

from .test_pczt import _mixed_real_and_dummy_orchard_bundle
from .test_pczt_ironwood import (
    PCZT_V6_GLOBAL,
    _TRANSPARENT_INPUT_100K,
    _external_recipient_ironwood_action,
    _review_approve,
    _review_reject_up_to_the_choice,
)
from .unverified_address_consent import confirm_unverified_address_if_shown


_OWN_CHANGE_PATH = "m/44'/133'/0'/1/0"


def _own_account_change_output(client: ZcashCommandSender, value: int) -> PcztTransparentOutput:
    """A transparent change output of the account the transaction spends."""
    pubkey = client._compressed_pubkey_from_path(_OWN_CHANGE_PATH)  # pylint: disable=W0212
    pk_hash = ripemd160(hashlib.sha256(pubkey).digest())

    return PcztTransparentOutput(
        value=value,
        script_pubkey=bytes.fromhex("76a914") + pk_hash + bytes.fromhex("88ac"),
        signing_path=_OWN_CHANGE_PATH,
    )


def _shielded_spend_with_transparent_change(client: ZcashCommandSender, spend: str) -> dict:
    """A shielded payment of 180000 to an external recipient, its remainder paid to transparent change.

    The action spends 200000. With a transparent input of 100000 beside it (`mixed`), the change is
    115000; without one, 15000. The fee is 5000 either way.
    """
    if spend == "orchard":
        base = _mixed_real_and_dummy_orchard_bundle()
        action = base.actions[0]
        bundle = {"orchard_bundle": PcztOrchardBundle(
            actions=[action], flags=base.flags, value_balance=action.spend_value - action.value, anchor=base.anchor
        )}
        pczt_global = PcztGlobal()
    else:
        action = _external_recipient_ironwood_action()
        bundle = {"ironwood_bundle": PcztIronwoodBundle(
            actions=[action], flags=3, value_balance=action.spend_value - action.value, anchor=bytes(32)
        )}
        pczt_global = PCZT_V6_GLOBAL
    transparent_inputs = [_TRANSPARENT_INPUT_100K] if spend == "mixed" else []
    change = action.spend_value - action.value - 5000 + sum(i.value for i in transparent_inputs)

    return {
        "pczt_global": pczt_global,
        "transparent_inputs": transparent_inputs,
        "transparent_outputs": [_own_account_change_output(client, change)],
        **bundle,
    }


@pytest.mark.parametrize("spend", ["orchard", "ironwood", "mixed"])
def test_pczt_shielded_spend_shows_its_transparent_change(
    backend,
    scenario_navigator: NavigateWithScenario,
    spend,
):
    """Transparent change of a shielded spend is shown by its amount, public pool and account.

    It returns to the account being spent, yet the value it carries becomes public, so the review
    shows it beside the shielded recipient instead of hiding it as change, and names the transfer
    accordingly. Signing then proceeds as for any approved review.
    """
    client = ZcashCommandSender(backend)

    with client.send_pczt(**_shielded_spend_with_transparent_change(client, spend)):
        _review_approve(scenario_navigator, f"test_pczt_shielded_spend_shows_its_transparent_change_{spend}")

    if spend == "orchard":
        assert len(client.pczt_sign_orchard(action_index=0).data) == 64
    else:
        assert len(client.pczt_sign_ironwood(action_index=0).data) == 64
    if spend == "mixed":
        assert len(client.pczt_sign_transparent(input_index=0).data) > 0


def test_pczt_shielded_spend_transparent_change_rejected(
    backend,
    scenario_navigator: NavigateWithScenario,
):
    """Rejecting the review that shows the transparent change releases no signature."""
    client = ZcashCommandSender(backend)

    with pytest.raises(ExceptionRAPDU) as e:
        with client.send_pczt(**_shielded_spend_with_transparent_change(client, "ironwood")):
            snapshots = "test_pczt_shielded_spend_transparent_change_rejected"
            confirm_unverified_address_if_shown(scenario_navigator, snapshots)
            _review_reject_up_to_the_choice(scenario_navigator, snapshots)

    assert e.value.status == Errors.SW_DENY
    assert len(e.value.data) == 0

    with pytest.raises(ExceptionRAPDU):
        client.pczt_sign_ironwood(action_index=0)
