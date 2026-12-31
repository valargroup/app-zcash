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

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;

use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::{Field, NbglAddressReview};

use crate::utils::AccountName;
use crate::{AppSW, app_ui::load_glyph};

fn display_address(comm: &mut Comm, review_title: &str, addr: &str) -> Result<bool, AppSW> {
    // Display the address confirmation screen.
    Ok(NbglAddressReview::new()
        .glyph(load_glyph())
        .review_title(review_title)
        .show(comm, addr))
}

pub fn ui_display_pk(comm: &mut Comm, addr: &str) -> Result<bool, AppSW> {
    // Display the address confirmation screen.
    display_address(comm, "Verify address", addr)
}

/// Shows both addresses of an account to receive at. `kind` says which one `shielded_addr` is.
pub fn ui_display_shielded_address(
    comm: &mut Comm,
    kind: &str,
    shielded_addr: &str,
    transparent_addr: &str,
) -> Result<bool, AppSW> {
    let public_address = [Field {
        name: "Public Address",
        value: transparent_addr,
    }];

    Ok(NbglAddressReview::new()
        .glyph(load_glyph())
        .review_title("Verify Zcash addresses")
        .review_subtitle(kind)
        .set_tag_value_list(&public_address)
        .show(comm, shielded_addr))
}

// Viewing keys can be long, shorten them for better display.
fn shorten_fvk_to_display<'s>(
    viewing_key: &'s str,
    shortened_len: usize,
    prefix_len: usize,
    ellipsis: &str,
) -> Cow<'s, str> {
    if viewing_key.len() <= shortened_len {
        return Cow::Borrowed(viewing_key);
    }

    let suffix_len = shortened_len - prefix_len;

    let mut shortened = String::with_capacity(shortened_len);
    shortened.push_str(&viewing_key[..prefix_len]);
    shortened.push_str(ellipsis);
    shortened.push_str(&viewing_key[viewing_key.len() - suffix_len..]);

    Cow::Owned(shortened)
}

#[derive(Clone, Copy)]
enum KeyReview {
    Viewing,
    Combined,
    Receiving,
}

/// Name the account even when the displayed key has to be shortened.
fn ui_display_key(
    comm: &mut Comm,
    review_title: &str,
    fvk: &str,
    kind: KeyReview,
    account: u32,
) -> Result<bool, AppSW> {
    let viewing_key = if cfg!(any(ledger_device = "nanosplus", ledger_device = "nanox")) {
        const ELLIPSIS: &str = "\n ... \n";
        const ROW_LEN: usize = 18;
        const SHORTENED_DISPLAY_LEN: usize = ROW_LEN * 3 * 3 - ROW_LEN;
        const PREFIX_LEN: usize = ROW_LEN * 4;

        shorten_fvk_to_display(fvk, SHORTENED_DISPLAY_LEN, PREFIX_LEN, ELLIPSIS)
    } else {
        const ELLIPSIS: &str = " ... ";
        const SHORTENED_DISPLAY_LEN: usize = if cfg!(ledger_device = "apex_p") {
            125
        } else {
            132
        };
        const PREFIX_LEN: usize = (SHORTENED_DISPLAY_LEN - ELLIPSIS.len()) / 2;

        shorten_fvk_to_display(fvk, SHORTENED_DISPLAY_LEN, PREFIX_LEN, ELLIPSIS)
    };

    let account_str = format!("{}", AccountName(account));
    let fields = [
        Field {
            name: "Account",
            value: account_str.as_str(),
        },
        Field {
            name: "Bonsai key",
            value: "First receiving address",
        },
    ];
    let field_count = if matches!(kind, KeyReview::Combined) {
        2
    } else {
        1
    };
    #[allow(unused_mut)]
    let mut review = NbglAddressReview::new()
        .glyph(load_glyph())
        .review_title(review_title)
        .set_tag_value_list(&fields[..field_count]);

    #[cfg(not(any(ledger_device = "nanosplus", ledger_device = "nanox")))]
    {
        review = review.review_subtitle(match kind {
            KeyReview::Receiving => "This lets the connected wallet prepare a receiving address.",
            _ => "This lets the connected wallet access your accounts info",
        });
    }

    let approved = review.show(comm, viewing_key.as_ref());
    if approved {
        super::show_key_progress(match kind {
            KeyReview::Viewing => c"Exporting viewing key",
            _ => c"Preparing key",
        });
    }
    Ok(approved)
}

pub fn ui_display_pq_key(comm: &mut Comm, account: u32, index: u32) -> Result<bool, AppSW> {
    ui_display_key(
        comm,
        "Share PQ transparent public key?",
        &format!("External index {index}"),
        KeyReview::Receiving,
        account,
    )
}

pub fn ui_display_ufvk(
    comm: &mut Comm,
    ufvk: &str,
    account: u32,
    combined: bool,
) -> Result<bool, AppSW> {
    let (title, kind) = if combined {
        (
            "Share viewing key and Bonsai public key?",
            KeyReview::Combined,
        )
    } else {
        ("Share Zcash Unified Full Viewing Key?", KeyReview::Viewing)
    };
    ui_display_key(comm, title, ufvk, kind, account)
}

pub fn ui_display_orchard_fvk(
    comm: &mut Comm,
    orchard_fvk: &str,
    account: u32,
) -> Result<bool, AppSW> {
    ui_display_key(
        comm,
        "Share Zcash Orchard Full Viewing Key?",
        orchard_fvk,
        KeyReview::Viewing,
        account,
    )
}
