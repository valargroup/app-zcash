/*****************************************************************************
 *   Ledger App Boilerplate Rust.
 *   (c) 2023 Ledger SAS.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/
use crate::{
    AppSW,
    app_ui::load_glyph,
    consts::{ZCASH_DECIMALS_DIV, ZCASH_TICKER},
};

use alloc::{string::String, vec::Vec};
use ledger_device_sdk::io::Comm;
use ledger_device_sdk::log::error;
use ledger_device_sdk::nbgl::{
    Field, NbglReview, NbglStreamingReview, NbglStreamingReviewStatus, nbgl_tag_value::TagValue,
};

use crate::app_ui::unverified_address::{
    ui_confirm_unverified_addresses, unverified_address_count,
};
use crate::consts::{
    MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER, MAX_PCZT_TRANSPARENT_OUTPUTS_NUMBER,
    UNVERIFIED_ADDRESS_FIELD_VALUE,
};
use crate::tx::{OutputAddressKind, TransferType, TxOutput, TxPool};
use crate::utils::{AccountName, ensure_heap_headroom};
use alloc::boxed::Box;
use core::fmt;
use ledger_device_sdk::sys::nbgl_contentTagValue_t;

/// Heap the review builder takes for its three titles and their empty C strings, with margin.
const REVIEW_TITLES_HEAP: usize = 160;

/// Like `format!`, but fails instead of exiting the app when the heap cannot serve it.
pub(super) fn try_format(args: fmt::Arguments<'_>) -> Result<String, AppSW> {
    struct Length(usize);
    impl fmt::Write for Length {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0 += text.len();
            Ok(())
        }
    }

    let mut length = Length(0);
    fmt::write(&mut length, args).map_err(|_| AppSW::TechnicalProblem)?;
    let mut text = String::new();
    text.try_reserve_exact(length.0)
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    fmt::write(&mut text, args).map_err(|_| AppSW::TechnicalProblem)?;
    Ok(text)
}

/// Labels of the warning field, one per displayed output position. Static so that the field costs
/// the review no allocation beyond the copies the SDK makes, which matters at the heap ceiling.
const UNVERIFIED_FIELD_LABELS: [&str; 14] = [
    "Output #1 warning",
    "Output #2 warning",
    "Output #3 warning",
    "Output #4 warning",
    "Output #5 warning",
    "Output #6 warning",
    "Output #7 warning",
    "Output #8 warning",
    "Output #9 warning",
    "Output #10 warning",
    "Output #11 warning",
    "Output #12 warning",
    "Output #13 warning",
    "Output #14 warning",
];
const _: () = assert!(
    UNVERIFIED_FIELD_LABELS.len()
        == MAX_PCZT_TRANSPARENT_OUTPUTS_NUMBER + MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER
);

/// Labels of the field naming the value pool an output pays, one per displayed output position.
/// Static for the same reason as the warning labels.
const POOL_FIELD_LABELS: [&str; 14] = [
    "Output #1 privacy",
    "Output #2 privacy",
    "Output #3 privacy",
    "Output #4 privacy",
    "Output #5 privacy",
    "Output #6 privacy",
    "Output #7 privacy",
    "Output #8 privacy",
    "Output #9 privacy",
    "Output #10 privacy",
    "Output #11 privacy",
    "Output #12 privacy",
    "Output #13 privacy",
    "Output #14 privacy",
];
const _: () = assert!(POOL_FIELD_LABELS.len() == UNVERIFIED_FIELD_LABELS.len());

/// Label at 1-based `position` among `labels`.
fn position_label(labels: &[&'static str], position: usize) -> Result<&'static str, AppSW> {
    position
        .checked_sub(1)
        .and_then(|index| labels.get(index))
        .copied()
        .ok_or(AppSW::TechnicalProblem)
}

/// Warning label of the output displayed at 1-based `position`.
fn unverified_field_label(position: usize) -> Result<&'static str, AppSW> {
    position_label(&UNVERIFIED_FIELD_LABELS, position)
}

/// Pool label of the output displayed at 1-based `position`.
fn pool_field_label(position: usize) -> Result<&'static str, AppSW> {
    position_label(&POOL_FIELD_LABELS, position)
}

/// The value pool an output pays, as the review states it. Taken from the output itself, never from
/// its address: a unified address holds receivers of both pools and shows the same either way.
fn pool_field_value(pool: TxPool) -> &'static str {
    match pool {
        TxPool::Transparent => "Public (transparent)",
        TxPool::Orchard => "Private (shielded)",
    }
}

fn format_zec_amount(amount: u64) -> Result<String, AppSW> {
    // ZEC has 8 decimal places
    let whole = amount / ZCASH_DECIMALS_DIV;
    let fractional = amount % ZCASH_DECIMALS_DIV;
    try_format(format_args!("{}.{:08} {}", whole, fractional, ZCASH_TICKER))
}

/// A request rounded up to the allocator's 8-byte granularity.
const fn heap_block(bytes: usize) -> usize {
    bytes.next_multiple_of(8)
}

/// Heap `NbglReview::show` takes for `fields`; it exits the app on allocation failure.
/// The heap is first-fit with no block header, so one free block this large serves the whole build.
fn review_build_heap(fields: &[Field]) -> usize {
    let count = fields.len();
    let strings: usize = fields
        .iter()
        .map(|field| heap_block(field.name.len() + 1) + heap_block(field.value.len() + 1))
        .sum();

    heap_block(count * size_of::<TagValue>())
        // The SDK's `CField`: name and value C strings.
        + heap_block(count * size_of::<(Box<[u8]>, Box<[u8]>)>())
        + strings
        + 2 * heap_block(count * size_of::<Option<usize>>())
        + heap_block(count * size_of::<nbgl_contentTagValue_t>())
}

/// Display transaction outputs, fees and validity window for user confirmation.
///
/// `transfer_type` classifies the flow (public, shielding, deshielding, private
/// or mixed) and is shown as the review subtitle so the user can tell apart the
/// involved value pools.
///
/// `expiry_height` is always shown, including when it is zero: zero means the
/// transaction never expires, which is the widest possible window for it to be
/// broadcast and therefore the case the user most needs to see. `locktime` is
/// shown only when set, since zero constrains nothing.
pub fn ui_display_tx(
    comm: &mut Comm,
    outputs: &[TxOutput],
    fees: u64,
    transfer_type: TransferType,
    locktime: u32,
    expiry_height: u32,
    is_v7: bool,
) -> Result<bool, AppSW> {
    // Allocations here are fallible or pre-bounded: the host controls the review's size.
    let fees_str = format_zec_amount(fees)?;
    let locktime_str = try_format(format_args!("{locktime}"))?;
    let expiry_str = if expiry_height == 0 {
        try_format(format_args!("Never expires"))?
    } else {
        try_format(format_args!("{expiry_height}"))?
    };

    let displayed = outputs.iter().filter(|output| !output.is_change).count();
    let memos = outputs
        .iter()
        .filter(|output| !output.is_change && output.memo.is_some())
        .count();

    // Build name and value strings
    let mut name_strs = Vec::new();
    name_strs
        .try_reserve_exact(displayed)
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    let mut value_strs = Vec::new();
    value_strs
        .try_reserve_exact(displayed)
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;

    // Only internal change is hidden.
    for (idx, output) in outputs
        .iter()
        .filter(|output| !output.is_change)
        .enumerate()
    {
        // Make it 1-based for display
        let idx = idx + 1;
        name_strs.push((
            if output.address_kind == OutputAddressKind::PqChange {
                try_format(format_args!("Output #{idx} change"))?
            } else {
                try_format(format_args!("Output #{idx} amount"))?
            },
            (output.address_kind != OutputAddressKind::Internal)
                .then(|| try_format(format_args!("Output #{idx} address")))
                .transpose()?,
            output
                .own_account
                .map(|_| try_format(format_args!("Output #{idx} account")))
                .transpose()?,
            // The memo carries the index of its output, and is shown right after it below. Grouped
            // at the end under a label naming only the kind, a memo could not be traced back to a
            // recipient — an output without one contributes no field, so position identifies
            // nothing, and two memos exchanged between two outputs would draw the same screen.
            output
                .memo
                .as_ref()
                .map(|memo| try_format(format_args!("Output #{idx} {}", memo.label)))
                .transpose()?,
        ));

        value_strs.push((
            format_zec_amount(output.amount)?,
            output
                .own_account
                .map(|account| try_format(format_args!("{}", AccountName(account))))
                .transpose()?,
        ));
    }

    let unverified = unverified_address_count(outputs);
    let own_accounts = outputs
        .iter()
        .filter(|output| !output.is_change && output.own_account.is_some())
        .count();
    let addresses = name_strs.iter().filter(|names| names.1.is_some()).count();

    // Amount, pool and address per output, its account and memo, then fees, lock time and expiry.
    let mut my_fields = Vec::new();
    my_fields
        .try_reserve_exact(2 * displayed + addresses + own_accounts + unverified + memos + 3)
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;

    // Use the same output order as the field labels above.
    for (idx, output) in outputs
        .iter()
        .filter(|output| !output.is_change)
        .enumerate()
    {
        my_fields.push(Field {
            name: name_strs[idx].0.as_str(),
            value: value_strs[idx].0.as_str(),
        });
        my_fields.push(Field {
            name: pool_field_label(idx + 1)?,
            value: pool_field_value(output.pool),
        });
        if let (Some(label), Some(account)) =
            (name_strs[idx].2.as_ref(), value_strs[idx].1.as_ref())
        {
            my_fields.push(Field {
                name: label.as_str(),
                value: account.as_str(),
            });
        }
        if output.address_kind == OutputAddressKind::ShieldedReceiverOnly {
            my_fields.push(Field {
                name: unverified_field_label(idx + 1)?,
                value: UNVERIFIED_ADDRESS_FIELD_VALUE,
            });
        }
        if output.address_kind == OutputAddressKind::Internal {
            // Shown by its account alone: an output without one would have no destination.
            if output.own_account.is_none() {
                error!("Internal output without an account");
                return Err(AppSW::TechnicalProblem);
            }
        } else {
            let Some(label) = name_strs[idx].1.as_ref() else {
                error!("Address label missing for a displayed address");
                return Err(AppSW::TechnicalProblem);
            };
            my_fields.push(Field {
                name: label.as_str(),
                value: output.address.as_str(),
            });
        }

        if let (Some(label), Some(memo)) = (name_strs[idx].3.as_ref(), output.memo.as_ref()) {
            my_fields.push(Field {
                name: label.as_str(),
                value: memo.value.as_str(),
            });
        }
    }

    my_fields.push(Field {
        name: "Fees",
        value: fees_str.as_str(),
    });

    if locktime != 0 {
        my_fields.push(Field {
            name: "Lock time",
            value: locktime_str.as_str(),
        });
    }

    my_fields.push(Field {
        name: "Expiry height",
        value: expiry_str.as_str(),
    });

    ensure_heap_headroom(REVIEW_TITLES_HEAP)?;
    let review: NbglReview = NbglReview::new()
        .titles(
            "Review transaction to send ZEC",
            transfer_type.subtitle(),
            "Sign transaction",
        )
        .glyph(load_glyph());

    // The SDK copies each name and value. A full V7 review with long PQ transparent
    // addresses can exceed the device heap even after all outputs fit in the parser.
    if let Err(error) = ensure_heap_headroom(review_build_heap(&my_fields)) {
        if !is_v7 || unverified != 0 {
            return Err(error);
        }
        drop(review);
        return review_in_sections(comm, &my_fields, transfer_type);
    }

    // One warning for the whole transaction, after the heap checks so that a review too large to
    // draw is refused before the user is asked anything.
    if unverified > 0 && !ui_confirm_unverified_addresses(comm, unverified)? {
        return Ok(false);
    }

    Ok(review.show(comm, &my_fields))
}

/// Keep only one section of SDK copies live. Approval requires every section and the final prompt.
#[inline(never)]
fn review_in_sections(
    comm: &mut Comm,
    fields: &[Field],
    transfer_type: TransferType,
) -> Result<bool, AppSW> {
    // Preflight the largest section plus the retained review icon and titles before
    // displaying anything. Recheck each section after the SDK has started the review.
    const FIELDS_PER_SECTION: usize = 3;
    let largest = fields
        .chunks(FIELDS_PER_SECTION)
        .map(review_build_heap)
        .max()
        .ok_or(AppSW::TechnicalProblem)?;
    ensure_heap_headroom(largest + REVIEW_TITLES_HEAP)?;
    let review = NbglStreamingReview::new().glyph(load_glyph());
    if !review.start(
        comm,
        "Review transaction to send ZEC",
        Some(transfer_type.subtitle()),
    ) {
        return Ok(false);
    }
    // A public payment has three fields: amount, privacy and address.
    for section in fields.chunks(FIELDS_PER_SECTION) {
        ensure_heap_headroom(review_build_heap(section))?;
        if !matches!(review.next(comm, section), NbglStreamingReviewStatus::Next) {
            return Ok(false);
        }
    }
    Ok(review.finish(comm, "Sign transaction"))
}
