use alloc::string::String;
use alloc::vec::Vec;
use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::{Field, NbglChoice, NbglReview};
use ledger_device_sdk::sys::nbgl_useCaseSpinner;
use zcash_address::unified::{Address as UnifiedAddress, Encoding, Receiver, Revision, Uitem};

use crate::AppSW;
use crate::app_ui::load_glyph;
use crate::app_ui::sign::{REVIEW_TITLES_HEAP, format_zec_amount, review_build_heap, try_format};
use crate::consts::ZCASH_NETWORK;
use crate::key_switch::{Payee, Review};
use crate::utils::{HexSlice, ensure_heap_headroom};

/// Leaves of the Bonsai key between two turns of the spinner.
const LEAVES_PER_TURN: u32 = 64;

/// Asks whether to share the account's viewing key with the wallet.
#[inline(never)]
pub fn ui_confirm_pairing(comm: &mut Comm) -> bool {
    NbglChoice::new().glyph(load_glyph()).show(
        comm,
        "Pair with this wallet?",
        "It will see your balance and payments. It can't spend.",
        "Pair",
        "Reject",
    )
}

/// Shows that the app is at work, with `leaves` of the Bonsai key done.
pub fn ui_show_progress(leaves: u32) {
    if leaves.is_multiple_of(LEAVES_PER_TURN) {
        // The SDK's `NbglSpinner` keeps its texts on the heap for good, in the way of the next request.
        // SAFETY: the text is a static, which NBGL may go on reading.
        unsafe { nbgl_useCaseSpinner(c"Checking the request".as_ptr()) };
    }
}

/// Shows a key switch and returns whether the user approved it.
#[inline(never)]
pub fn ui_review_key_switch(comm: &mut Comm, review: &Review) -> Result<bool, AppSW> {
    let mut rows: Vec<(String, String)> = Vec::new();
    rows.try_reserve_exact(review.inputs.len() + 2 * review.outputs.len() + 3)
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;

    for (i, value) in review.inputs.iter().enumerate() {
        rows.push((
            try_format(format_args!("Spend note {}", i + 1))?,
            format_zec_amount(*value)?,
        ));
    }
    for (i, output) in review.outputs.iter().enumerate() {
        let name = match output.payee {
            Payee::Change => "Keep",
            Payee::Own => "Pay yourself",
            Payee::Other => "Send",
        };
        rows.push((
            try_format(format_args!("{} (output {})", name, i + 1))?,
            format_zec_amount(output.value)?,
        ));
        // An address of the account that no wallet shows its user tells them nothing.
        if output.payee != Payee::Change {
            let address = UnifiedAddress::try_from_items(
                Revision::R0,
                alloc::vec![Uitem::Data(Receiver::Orchard(output.address))],
            )
            .map_err(|_| AppSW::TechnicalProblem)?;
            rows.push((
                try_format(format_args!("Output {} address", i + 1))?,
                address.encode(&ZCASH_NETWORK),
            ));
        }
    }
    rows.push((
        try_format(format_args!("Fees"))?,
        format_zec_amount(review.fee)?,
    ));
    rows.push((
        try_format(format_args!("Expiry height"))?,
        try_format(format_args!("{}", review.expiry_height))?,
    ));
    rows.push((
        try_format(format_args!("Move spending to Bonsai key"))?,
        try_format(format_args!("{}", HexSlice(&review.to_prove.public_key)))?,
    ));

    let mut fields = Vec::new();
    fields
        .try_reserve_exact(rows.len())
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    fields.extend(rows.iter().map(|(name, value)| Field { name, value }));

    ensure_heap_headroom(REVIEW_TITLES_HEAP + review_build_heap(&fields))?;
    Ok(NbglReview::new()
        .titles(
            "Review key switch",
            "Payments will need this device's Bonsai key",
            "Sign key switch?",
        )
        .glyph(load_glyph())
        .show(comm, &fields))
}
