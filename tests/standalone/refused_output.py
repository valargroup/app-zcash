"""The screen shown in place of the review when a shielded output of the transaction was refused."""

from contextlib import AbstractContextManager

import pytest
from application_client.pczt import PcztTransparentInput, PcztTransparentOutput
from application_client.zcash_command_sender import Errors
from ragger.error import ExceptionRAPDU
from ragger.navigator import NavigateWithScenario, NavInsID

REFUSED_OUTPUT_SNAPSHOTS = "pczt_refused_output"

# A transaction whose shielded outputs are all dummies has nothing to review and is refused with
# `IncorrectData` before any output refusal. This pair gives such a transaction an output to show.
REVIEWED_TRANSPARENT_INPUT = PcztTransparentInput(
    prevout_txid=bytes.fromhex("58854aa4e2e3b82aa2040c0bc3a6dc9b8ac6acb5e15bf0cfeacd09e77249c18a"),
    prevout_index=0,
    value=100000,
    script_pubkey=bytes.fromhex("76a914ca3ba17907dde979bf4e88f5c1be0ddf0847b25d88ac"),
    sequence=bytes.fromhex("00000000"),
    signing_path="m/44'/133'/0'/0/2",
)
REVIEWED_TRANSPARENT_OUTPUT = PcztTransparentOutput(
    value=90000,
    script_pubkey=bytes.fromhex("76a91431352ad6f20315d1233d6e6da7ec1d6958f2bf1988ac"),
)


def dismiss_refused_output(scenario_navigator: NavigateWithScenario) -> None:
    """Reject the transaction from the refusal screen, comparing it with its golden snapshots."""
    navigator = scenario_navigator.navigator
    if scenario_navigator.device.touchable:
        navigator.navigate_and_compare(
            path=scenario_navigator.screenshot_path,
            test_case_name=REFUSED_OUTPUT_SNAPSHOTS,
            instructions=[NavInsID.USE_CASE_CHOICE_CONFIRM],
            screen_change_after_last_instruction=False,
        )
        return
    navigator.navigate_until_text_and_compare(
        navigate_instruction=NavInsID.RIGHT_CLICK,
        validation_instructions=[NavInsID.BOTH_CLICK],
        text="^Reject",
        path=scenario_navigator.screenshot_path,
        test_case_name=REFUSED_OUTPUT_SNAPSHOTS,
        screen_change_after_last_instruction=False,
    )


def assert_output_refused_at_review(
    scenario_navigator: NavigateWithScenario,
    send: AbstractContextManager,
) -> None:
    """Every action is answered as accepted; the refusal comes where the review would start.

    `send` is the context of `ZcashCommandSender.send_pczt`: it yields once the step that starts
    the review is pending, which here draws the refusal screen instead.
    """
    with pytest.raises(ExceptionRAPDU) as error:
        with send:
            dismiss_refused_output(scenario_navigator)
    assert error.value.status == Errors.SW_DENY
    assert not error.value.data
    scenario_navigator.backend.wait_for_home_screen()
