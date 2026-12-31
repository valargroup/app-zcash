use ledger_device_sdk::include_gif;
use ledger_device_sdk::nbgl::NbglGlyph;

pub mod address;
pub mod key_switch;
pub mod menu;
pub mod own_account;
pub mod refused_output;
pub mod sign;
pub mod unverified_address;

// Distinct testnet glyphs; `include_gif!` needs a literal path, hence a macro.
macro_rules! variant_glyph {
    ($mainnet:tt, $testnet:tt) => {{
        #[cfg(not(feature = "variant_testnet"))]
        const GLYPH: NbglGlyph = NbglGlyph::from_include(include_gif!($mainnet, NBGL));
        #[cfg(feature = "variant_testnet")]
        const GLYPH: NbglGlyph = NbglGlyph::from_include(include_gif!($testnet, NBGL));
        &GLYPH
    }};
}

fn load_glyph() -> &'static NbglGlyph<'static> {
    #[cfg(ledger_device = "apex_p")]
    let glyph = variant_glyph!("glyphs/zcash_48px.png", "glyphs/zcash_48px_test.png");
    #[cfg(any(ledger_device = "stax", ledger_device = "flex"))]
    let glyph = variant_glyph!("glyphs/zcash_64px.png", "glyphs/zcash_64px_test.png");
    #[cfg(any(ledger_device = "nanosplus", ledger_device = "nanox"))]
    let glyph = variant_glyph!(
        "icons/nanox_app_zcash.gif",
        "icons/nanox_app_zcash_test.gif"
    );
    glyph
}

fn load_ui_menu_glyph() -> &'static NbglGlyph<'static> {
    #[cfg(ledger_device = "apex_p")]
    let glyph = variant_glyph!("glyphs/zcash_48px.png", "glyphs/zcash_48px_test.png");
    #[cfg(any(ledger_device = "stax", ledger_device = "flex"))]
    let glyph = variant_glyph!("glyphs/zcash_64px.png", "glyphs/zcash_64px_test.png");
    #[cfg(any(ledger_device = "nanosplus", ledger_device = "nanox"))]
    let glyph = variant_glyph!(
        "glyphs/home_nano_nbgl.png",
        "glyphs/home_nano_nbgl_test.png"
    );
    glyph
}

/// Drop the interactive review before the next button event can revisit its
/// temporary address and account fields during the streamed export.
pub fn show_key_progress(label: &'static core::ffi::CStr) {
    // SAFETY: NBGL retains the label, so it must outlive the entire export.
    unsafe { ledger_device_sdk::sys::nbgl_useCaseSpinner(label.as_ptr()) }
}

/// NBGL's spinner consumes navigation without installing a review or menu callback.
pub fn show_signing_progress(completed: u8, total: u8) {
    use core::fmt::Write;

    // NBGL retains the current label and compares it with the next one. Keep both
    // alive without allocating from the heap reserved for the approved signature.
    static mut LABELS: [[u8; 24]; 2] = [[0; 24]; 2];
    static mut SLOT: usize = 0;
    let mut text = arrayvec::ArrayString::<24>::new();
    if completed < total {
        let _ = write!(text, "Signing {}/{}", completed + 1, total);
    } else {
        // A mixed payment can still need signatures from another pool.
        text.push_str("Signing");
    }
    // SAFETY: Only the single app command loop updates these buffers. The
    // inactive slot is no longer displayed and each label fits with a trailing NUL.
    unsafe {
        SLOT ^= 1;
        let labels = &raw mut LABELS;
        let label = &mut (*labels)[SLOT];
        label[..text.len()].copy_from_slice(text.as_bytes());
        label[text.len()] = 0;
        ledger_device_sdk::sys::nbgl_useCaseSpinner(label.as_ptr().cast());
    }
}
