use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::NbglChoice;

use crate::app_ui::load_glyph;
use crate::consts::{
    REFUSED_OUTPUT_CANCEL, REFUSED_OUTPUT_CONFIRM, REFUSED_OUTPUT_DESCRIPTION, REFUSED_OUTPUT_TITLE,
};

/// Tell the user, in place of the review, that the transaction is refused because one of its
/// outputs could not be checked. It blocks like the review does, so the host cannot tell the two
/// apart before the user answers, and both answers reject.
#[inline(never)]
pub fn ui_show_refused_output(comm: &mut Comm) {
    let _ = NbglChoice::new().glyph(load_glyph()).show(
        comm,
        REFUSED_OUTPUT_TITLE,
        REFUSED_OUTPUT_DESCRIPTION,
        REFUSED_OUTPUT_CONFIRM,
        REFUSED_OUTPUT_CANCEL,
    );
}
