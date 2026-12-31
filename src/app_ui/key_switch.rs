use alloc::string::String;
use alloc::vec::Vec;
use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::{Field, NbglChoice, NbglReview};
use ledger_device_sdk::sys::nbgl_useCaseSpinner;
use orchard::keys::Scope;

use crate::AppSW;
use crate::app_ui::load_glyph;
use crate::app_ui::sign::{
    REVIEW_TITLES_HEAP, format_zec_amount, review_build_heap, try_format, ui_display_tx,
};
use crate::app_ui::unverified_address::ui_confirm_unverified_addresses;
use crate::consts::UNVERIFIED_ADDRESS_FIELD_VALUE;
use crate::key_switch::{Kind, Review, ReviewedOutput};
use crate::parser::encode_user_address;
use crate::tx::{OutputAddressKind, TransferType, TxOutput, TxOutputMemo, TxPool};
use crate::utils::{HexSlice, ensure_heap_headroom};

/// Asks whether to share what the wallet needs to build a key switch. That lets a wallet with the
/// viewing key recognize the account's key commitment, and opens the way to [`ui_confirm_check`]'s
/// answer without another question.
#[inline(never)]
pub fn ui_confirm_prepare(comm: &mut Comm) -> bool {
    NbglChoice::new().glyph(load_glyph()).show(
        comm,
        "Prepare a key switch?",
        "This wallet will get your 1st Account's Bonsai public key, and can tell which key switch \
         and notes are yours. It can't spend. You can't undo this.",
        "Share",
        "Reject",
    )
}

/// Asks whether to check a transaction from a wallet that didn't prepare a key switch in this run of
/// the app. The answer tells it if the notes in it are the account's.
#[inline(never)]
pub fn ui_confirm_check(comm: &mut Comm, kind: Kind) -> bool {
    NbglChoice::new().glyph(load_glyph()).show(
        comm,
        match kind {
            Kind::KeySwitch => "Check a key switch?",
            Kind::Payment => "Check a payment?",
        },
        "This wallet will learn if the notes in it belong to your 1st Account.",
        "Check",
        "Reject",
    )
}

/// Shows that the app is at work. The events it handles meanwhile turn the spinner.
pub fn ui_show_checking() {
    // The SDK's `NbglSpinner` keeps its texts on the heap for good, in the way of the next request.
    // SAFETY: the text is a static, which NBGL may go on reading.
    unsafe { nbgl_useCaseSpinner(c"Checking the request".as_ptr()) };
}

/// Shows that the app signs, until [`crate::handlers::key_switch::serve_signature`] is done.
pub fn ui_show_signing() {
    // SAFETY: as in [`ui_show_checking`].
    unsafe { nbgl_useCaseSpinner(c"Signing the payment".as_ptr()) };
}

/// The unified address that the user entered for `output`, or the one with only its receiver when
/// the wallet didn't send the others.
fn encode_address(output: &ReviewedOutput) -> Result<String, AppSW> {
    encode_user_address(
        output.receivers.as_ref().unwrap_or(&Default::default()),
        output.address,
    )
}

/// Takes the memo out of `output`, as a copy. The memos lie behind the memory that the request had.
/// Left there, they would split what a review needs in one piece.
fn take_memo(output: &mut ReviewedOutput) -> Result<Option<TxOutputMemo>, AppSW> {
    let Some(memo) = output.memo.take() else {
        return Ok(None);
    };
    Ok(Some(TxOutputMemo {
        value: try_format(format_args!("{}", memo.value))?,
        ..memo
    }))
}

/// Shows a payment as the app shows every other one, and returns whether the user approved it. Takes
/// the memos out of `review`.
#[inline(never)]
pub fn ui_review_payment(comm: &mut Comm, review: &mut Review) -> Result<bool, AppSW> {
    let mut outputs = Vec::new();
    outputs
        .try_reserve_exact(review.outputs.len())
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    let is_change = |output: &ReviewedOutput| output.scope == Some(Scope::Internal);
    // Change is left out, but not when there is nothing else to show: see
    // `reveal_self_transfer_outputs`.
    let has_payee = !review.outputs.iter().all(is_change);
    for output in &mut review.outputs {
        let address_kind = match (output.scope, &output.receivers) {
            (Some(Scope::Internal), _) => OutputAddressKind::Internal,
            (_, Some(_)) => OutputAddressKind::UserEntered,
            (Some(Scope::External), None) => OutputAddressKind::Owned,
            (None, None) => OutputAddressKind::ShieldedReceiverOnly,
        };
        let address = match address_kind {
            OutputAddressKind::Internal => String::new(),
            _ => encode_address(output)?,
        };
        outputs.push(TxOutput {
            amount: output.value,
            address,
            is_change: has_payee && is_change(output),
            memo: take_memo(output)?,
            pool: TxPool::Orchard,
            own_account: output.scope.map(|_| 0),
            address_kind,
        });
    }
    ui_display_tx(
        comm,
        &outputs,
        review.fee,
        TransferType::PrivateToPrivate,
        0,
        review.expiry_height,
    )
}

/// Shows a key switch, with whom it pays, and returns whether the user approved it. Takes the memos
/// out of `review`.
#[inline(never)]
pub fn ui_review_key_switch(comm: &mut Comm, review: &mut Review) -> Result<bool, AppSW> {
    let mut rows: Vec<(String, String)> = Vec::new();
    // The two pools, up to four rows of each payment, what is kept, and three more.
    rows.try_reserve_exact(4 * review.outputs.len() + 6)
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;

    for (pool, spent) in [("Ironwood", &review.ironwood), ("Orchard", &review.orchard)] {
        if spent.notes > 0 {
            rows.push((
                try_format(format_args!("{} notes ({})", pool, spent.notes))?,
                format_zec_amount(spent.value)?,
            ));
        }
    }
    let (mut paid, mut kept, mut unverified) = (0, 0, 0);
    for output in &mut review.outputs {
        // An address of the account that no wallet shows its user would tell them nothing.
        if output.scope == Some(Scope::Internal) {
            kept += output.value;
            continue;
        }
        paid += 1;
        let payee = match output.scope {
            Some(_) => "Pay yourself",
            None => "Pay",
        };
        rows.push((
            try_format(format_args!("{payee} (output {paid})"))?,
            format_zec_amount(output.value)?,
        ));
        if output.scope.is_none() && output.receivers.is_none() {
            unverified += 1;
            rows.push((
                try_format(format_args!("Output {paid} warning"))?,
                try_format(format_args!("{UNVERIFIED_ADDRESS_FIELD_VALUE}"))?,
            ));
        }
        rows.push((
            try_format(format_args!("Output {paid} address"))?,
            encode_address(output)?,
        ));
        if let Some(memo) = take_memo(output)? {
            rows.push((
                try_format(format_args!("Output {paid} {}", memo.label))?,
                memo.value,
            ));
        }
    }
    if kept > 0 {
        rows.push((
            try_format(format_args!("Moved to new keys"))?,
            format_zec_amount(kept)?,
        ));
    }
    rows.push((
        try_format(format_args!("Fees"))?,
        format_zec_amount(review.fee)?,
    ));
    rows.push((
        try_format(format_args!("Expiry height"))?,
        if review.expiry_height == 0 {
            try_format(format_args!("Never expires"))?
        } else {
            try_format(format_args!("{}", review.expiry_height))?
        },
    ));
    rows.push((
        try_format(format_args!("Bonsai key"))?,
        try_format(format_args!("{}", HexSlice(&review.public_key)))?,
    ));

    let mut fields = Vec::new();
    fields
        .try_reserve_exact(rows.len())
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    fields.extend(rows.iter().map(|(name, value)| Field { name, value }));

    ensure_heap_headroom(REVIEW_TITLES_HEAP + review_build_heap(&fields))?;
    if unverified > 0 && !ui_confirm_unverified_addresses(comm, unverified)? {
        return Ok(false);
    }
    let (title, subtitle, question) = if paid > 0 {
        (
            "Review payment and key switch",
            "The rest moves to a Bonsai key from your recovery phrase.",
            "Sign payment and key switch?",
        )
    } else {
        (
            "Review key switch",
            "This moves your funds to a Bonsai key from your recovery phrase.",
            "Sign key switch?",
        )
    };
    Ok(NbglReview::new()
        .titles(title, subtitle, question)
        .glyph(load_glyph())
        .show(comm, &fields))
}

pub fn review_vote(comm: &mut Comm, message: &[u8; 112]) -> Result<bool, AppSW> {
    let round = try_format(format_args!("{}", HexSlice(&message[16..48])))?;
    let authority = try_format(format_args!("{}", HexSlice(&message[48..80])))?;
    Ok(NbglReview::new()
        .titles("Delegate votes", "1st Account", "Approve delegation?")
        .glyph(load_glyph())
        .show(
            comm,
            &[
                Field {
                    name: "Permission",
                    value: "Voting only. No funds move.",
                },
                Field {
                    name: "Round",
                    value: &round,
                },
                Field {
                    name: "Authority commitment",
                    value: &authority,
                },
            ],
        ))
}
