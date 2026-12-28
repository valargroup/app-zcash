"""Answers to the warning shown before the review when an output address cannot be checked."""

import time

from ragger.navigator import NavigateWithScenario, NavInsID

WARNING_TITLE_PATTERN = "Address cannot"
REVIEW_TITLE_PATTERN = "Review"


def _warning_is_shown(scenario_navigator: NavigateWithScenario, timeout: float = 3.0) -> bool:
    """Whether the warning is on screen, polling while the device may still be answering the last packet."""
    backend = scenario_navigator.backend
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if backend.compare_screen_with_text(WARNING_TITLE_PATTERN):
                return True
            if backend.compare_screen_with_text(REVIEW_TITLE_PATTERN):
                return False
        except Exception:  # pylint: disable=broad-exception-caught
            # The screen content cannot be read while the device is still busy.
            pass
        time.sleep(0.2)
    return False


def unverified_address_consent(
    scenario_navigator: NavigateWithScenario, snapshot_test_name: str, approve: bool = True, is_shown: bool = False
) -> None:
    """Navigate the warning screen, comparing it with its golden snapshots.

    Waits for the screen to change first, unless the caller says that the warning already `is_shown`.
    """
    navigator = scenario_navigator.navigator
    snapshots = f"{snapshot_test_name}_unverified_address_{'continue' if approve else 'reject'}"
    if scenario_navigator.device.touchable:
        navigator.navigate_and_compare(
            path=scenario_navigator.screenshot_path,
            test_case_name=snapshots,
            instructions=[NavInsID.USE_CASE_CHOICE_CONFIRM if approve else NavInsID.USE_CASE_CHOICE_REJECT],
            screen_change_before_first_instruction=not is_shown,
            screen_change_after_last_instruction=False,
        )
        return
    # The description spans a varying number of pages ahead of the two choices.
    navigator.navigate_until_text_and_compare(
        navigate_instruction=NavInsID.RIGHT_CLICK,
        validation_instructions=[NavInsID.BOTH_CLICK],
        text="^Continue$" if approve else "^Reject transaction$",
        path=scenario_navigator.screenshot_path,
        test_case_name=snapshots,
        screen_change_before_first_instruction=not is_shown,
        screen_change_after_last_instruction=False,
    )


def confirm_unverified_address_if_shown(scenario_navigator: NavigateWithScenario, snapshot_test_name: str) -> None:
    """Continue past the warning when the transaction raises it, compared with its own golden snapshots."""
    if not _warning_is_shown(scenario_navigator):
        return
    unverified_address_consent(scenario_navigator, snapshot_test_name)


def continue_past_unverified_address_if_shown(scenario_navigator: NavigateWithScenario) -> None:
    """Continue past the warning when the transaction raises it, without comparing screens."""
    if not _warning_is_shown(scenario_navigator):
        return
    navigator = scenario_navigator.navigator
    if scenario_navigator.device.touchable:
        navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM], screen_change_after_last_instruction=False)
        return
    navigator.navigate_until_text(
        navigate_instruction=NavInsID.RIGHT_CLICK,
        validation_instructions=[NavInsID.BOTH_CLICK],
        text="^Continue$",
        screen_change_after_last_instruction=False,
    )
