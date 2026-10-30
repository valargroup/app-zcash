use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::NbglChoice;

use crate::AppSW;
use crate::app_ui::{load_glyph, sign::try_format};
use crate::consts::{
    UNVERIFIED_ADDRESS_ACCEPT, UNVERIFIED_ADDRESS_DESCRIPTION, UNVERIFIED_ADDRESS_REJECT,
    UNVERIFIED_ADDRESS_TITLE,
};
use crate::tx::{OutputAddressKind, TxOutput};

/// Number of displayed outputs whose address the user cannot match to the one they entered.
pub fn unverified_address_count(outputs: &[TxOutput]) -> usize {
    outputs
        .iter()
        .filter(|output| {
            !output.is_change && output.address_kind == OutputAddressKind::ShieldedReceiverOnly
        })
        .count()
}

/// Warn once, before the review, that `count` output addresses cannot be checked against the
/// wallet. Returns whether the user chose to continue.
#[inline(never)]
pub fn ui_confirm_unverified_addresses(comm: &mut Comm, count: usize) -> Result<bool, AppSW> {
    let title = try_format(format_args!(
        "{UNVERIFIED_ADDRESS_TITLE} for {count} output(s)"
    ))?;

    Ok(NbglChoice::new().glyph(load_glyph()).show(
        comm,
        &title,
        UNVERIFIED_ADDRESS_DESCRIPTION,
        UNVERIFIED_ADDRESS_ACCEPT,
        UNVERIFIED_ADDRESS_REJECT,
    ))
}
