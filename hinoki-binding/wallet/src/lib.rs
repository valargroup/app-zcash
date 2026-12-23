//! The wallet's side of a key switch on the device, as a WebAssembly module: it reads the
//! wallet's request, checks it, has the user approve it and gives the app what to prove.
//!
//! The requests, the checks and the keys are the Keystone firmware's `zcash_hw_key` and orchard's
//! `hardware_wallet`, so a wallet needs no special case for a Ledger. The app runs this module
//! before the prover, behind the same page cache.

#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use app_zcash_hw_key::{
    review::{check, Checked, Keys, Review},
    wire::{Request, Response},
    PAIRING_BYTES,
};
use bonsai::v2::{KeyMode, SigningKey, PUBLIC_KEY_BYTES};
use orchard::hardware_wallet::{BONSAI_PUBLIC_SEED_BYTES, BONSAI_SECRET_BYTES};

#[cfg(target_arch = "wasm32")]
#[path = "../../core/src/allocator.rs"]
mod allocator;
#[cfg(target_arch = "wasm32")]
mod module;

/// The most bytes of review the app has room to show.
const REVIEW_BYTES: usize = 1024;

/// What the app does with a request, once the user has approved it.
pub enum Answer {
    /// Send the wallet this response.
    Respond(Vec<u8>),
    /// Prove the key switch for these inputs of the statement.
    Prove {
        /// The Bonsai public key that the key commitment binds.
        public_key: [u8; PUBLIC_KEY_BYTES],
        /// The SigHash the proof signs.
        sighash: [u8; 32],
    },
}

/// What the user is asked.
pub enum Question {
    /// Whether to share the viewing key with the wallet.
    Pair,
    /// Whether to make the key switch these lines describe: a label and its value in turn, each
    /// ended by a zero byte.
    Switch(String),
}

/// What the app derives from the account's spending key, which this module never has: working with
/// that key here would show in the pages the module touches. The layout is the app's
/// `device_keys_t`.
#[repr(C)]
pub struct Derived {
    /// Orchard's full viewing key.
    pub fvk: [u8; 96],
    /// The key commitment's trapdoor.
    pub trapdoor: [u8; 32],
    /// What the Bonsai key is built from.
    pub bonsai_secret: [u8; BONSAI_SECRET_BYTES],
    /// The Bonsai key's public seed.
    pub bonsai_public_seed: [u8; BONSAI_PUBLIC_SEED_BYTES],
}

impl Derived {
    /// Builds the Bonsai key, which is most of a request's work, and returns its public key.
    fn public_key(&mut self) -> [u8; PUBLIC_KEY_BYTES] {
        SigningKey::from_seed(KeyMode::Regular, &mut self.bonsai_secret, self.bonsai_public_seed)
            .public_key()
    }
}

/// Answers `request` with the device's `keys`, or says why not. `approve` asks the user, about
/// pairing before anything is derived, and about a key switch after its checks.
pub fn answer(
    request: &[u8],
    keys: impl FnOnce() -> Derived,
    approve: impl FnOnce(&Question) -> bool,
) -> Result<Answer, String> {
    let rejected = || "rejected on the device".to_string();
    match Request::decode(request)? {
        Request::Export => {
            if !approve(&Question::Pair) {
                return Err(rejected());
            }
            let mut keys = keys();
            let public_key = keys.public_key();
            let Derived { fvk, trapdoor, .. } = keys;
            Ok(Answer::Respond(Response::Export { fvk, trapdoor, public_key }.encode()))
        }
        Request::KeySwitch { .. } => {
            let mut keys = keys();
            let public_key = keys.public_key();
            let mut pairing = [0; PAIRING_BYTES];
            pairing[..PUBLIC_KEY_BYTES].copy_from_slice(&public_key);
            pairing[PUBLIC_KEY_BYTES..].copy_from_slice(&keys.trapdoor);
            let keys = Keys::new(&keys.fvk, &pairing).ok_or("the device's keys are invalid")?;
            let Checked::KeySwitch(review) = check(&keys, request)? else {
                return Err("not a key switch".to_string());
            };
            let shown = lines(&review, &public_key);
            if shown.len() > REVIEW_BYTES {
                return Err("the transaction has too much to show".to_string());
            }
            if !approve(&Question::Switch(shown)) {
                return Err(rejected());
            }
            Ok(Answer::Prove { public_key, sighash: review.sighash })
        }
        Request::Payment { .. } => Err("this app only makes key switches".to_string()),
    }
}

/// The lines the user approves for a key switch to `public_key`.
fn lines(review: &Review, public_key: &[u8; PUBLIC_KEY_BYTES]) -> String {
    let mut lines = String::new();
    let mut line = |label: &str, value: &str| {
        for text in [label, value] {
            lines.push_str(text);
            lines.push('\0');
        }
    };
    line("Move spending to Bonsai key", &hex::encode(public_key));
    let spent = review.inputs.iter().sum();
    let notes = review.inputs.len();
    line(&format!("Spend {notes} note{}", if notes == 1 { "" } else { "s" }), &zec(spent));
    for output in &review.outputs {
        let whose = match (output.change, output.mine) {
            (true, _) => "Keep",
            (_, true) => "Pay yourself",
            _ => "Send",
        };
        line(&format!("{whose} {} at", zec(output.value)), &output.address);
    }
    line("Fee", &zec(review.fee));
    lines
}

/// An amount of zatoshis in ZEC, without trailing zeros.
fn zec(zatoshis: u64) -> String {
    let (whole, rest) = (zatoshis / 100_000_000, zatoshis % 100_000_000);
    let digits = format!("{rest:08}");
    let digits = digits.trim_end_matches('0');
    let point = if digits.is_empty() { "" } else { "." };
    format!("{whole}{point}{digits} ZEC")
}
