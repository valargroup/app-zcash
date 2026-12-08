//! Bonsai keys from the device seed, as the software wallet derives them, and the tag that lets the
//! device trust a key's public key later without setting the key up again.
//!
//! The software path is the registered ZIP 32 key `m_ctx / 333' / coin_type' / account' / 0'`,
//! where `0'` is the external scope, then the full-width cryptovalue of child `index'` with tag
//! `[1, 0]`, whose first 60 bytes are the key's 40-byte secret and its public seed. The app never
//! sees the seed, so the OS derives the scope key and the app takes the last step.
use super::blake2::Blake2b;
use super::scheme::{Key, KeySetup, N, Node};
use crate::AppSW;
use crate::consts::ZCASH_BIP44_COIN_TYPE;
use ledger_device_sdk::ecc::HDKeyDeriveMode;
use ledger_device_sdk::sys::{CX_CURVE_SECP256K1, CX_OK, sys_hdkey_derive};
use zeroize::{Zeroize, Zeroizing};

/// The context string and ZIP number of the draft ZIP 333, as the wallet uses them. The context
/// string is still provisional, and a build for release must carry the final one, or every key
/// changes under the funds it holds.
const CONTEXT: &[u8] = b"Zcash PQ transparent keys";
const ZIP_NUMBER: u32 = 333;
/// The external scope, whose receivers the wallet gives out. ZIP 333 enables no other yet.
const EXTERNAL_SCOPE: u32 = 0;
const HARDENED: u32 = 0x8000_0000;
/// Path tag of a regular Bonsai key: scheme 1 (Bonsai), then mode 0 (regular). The network enters
/// only through the coin type, so Testnet and Regtest share keys, as they do in the wallet.
const KEY_TAG: &[u8] = &[1, 0];
/// Path tag of the account's tag key. Only this app uses it, at child 0' of the scope key, and the
/// different path tag keeps it apart from key 0.
const TAG_KEY_TAG: &[u8] = b"Ledger Bonsai key tag";
/// Keys the software wallet refuses, so the device does too.
const MAX_INDEX: u32 = HARDENED - 2;
const TAG_LABEL: &[u8] = b"Zakura Ledger Bonsai key tag v2";
pub const TAG_BYTES: usize = 32;

/// ZIP 32's registered TLV for the OS: the context string, then one empty path tag that the OS
/// reuses for every element after the ZIP number.
const fn context_tlv() -> [u8; CONTEXT.len() + 4] {
    let mut tlv = [0; CONTEXT.len() + 4];
    tlv[0] = 0x16;
    tlv[1] = CONTEXT.len() as u8; // 25 bytes, so it fits.
    let mut i = 0;
    while i < CONTEXT.len() {
        tlv[2 + i] = CONTEXT[i];
        i += 1;
    }
    tlv[CONTEXT.len() + 2] = 0xa0;
    tlv
}

/// The registered key `m_ctx / 333' / coin_type' / account' / 0'`: its secret, then its chain code.
fn scope_key(account: u32) -> Result<Zeroizing<[u8; 64]>, AppSW> {
    if account >= HARDENED {
        return Err(AppSW::IncorrectData);
    }
    let path = [
        ZIP_NUMBER | HARDENED,
        ZCASH_BIP44_COIN_TYPE | HARDENED,
        account | HARDENED,
        EXTERNAL_SCOPE | HARDENED,
    ];
    let tlv = context_tlv();
    let mut key = Zeroizing::new([0u8; 64]);
    let (sk, chain) = key.split_at_mut(32);
    // The registered derivation ignores the curve, but Speculos 0.27.8 authorizes the mode only
    // through an app curve when the app restricts its paths, so this names one the app holds.
    // SAFETY: every buffer outlives the call, and each length is its buffer's.
    let err = unsafe {
        sys_hdkey_derive(
            HDKeyDeriveMode::Zip32Registered as u8, // The enum is the OS's u8 mode byte.
            CX_CURVE_SECP256K1,
            path.as_ptr(),
            path.len(),
            sk.as_mut_ptr(),
            sk.len(),
            chain.as_mut_ptr(),
            chain.len(),
            tlv.as_ptr() as *mut u8,
            tlv.len(),
        )
    };
    if err != CX_OK {
        return Err(AppSW::TechnicalProblem);
    }
    Ok(key)
}

/// The full-width cryptovalue of child `child'` with `tag` under the scope key.
fn cryptovalue(scope: &[u8; 64], child: u32, tag: &[u8]) -> Result<Zeroizing<[u8; 64]>, AppSW> {
    ledger_zcash_crypto::zip32_registered_cryptovalue(
        scope[..32].try_into().unwrap(),
        scope[32..].try_into().unwrap(),
        child | HARDENED,
        tag,
    )
    .map_err(crate::zip32::map_ledger_crypto_error)
}

/// The 40-byte secret and the public seed of the account's regular Bonsai key `index`, passed to
/// `f`.
fn with_seeds<T>(
    account: u32,
    index: u32,
    f: impl FnOnce(&[u8; 2 * N], &Node) -> T,
) -> Result<T, AppSW> {
    if index > MAX_INDEX {
        return Err(AppSW::IncorrectData);
    }
    let material = cryptovalue(&*scope_key(account)?, index, KEY_TAG)?;
    Ok(f(
        material[..2 * N].try_into().unwrap(),
        material[2 * N..3 * N].try_into().unwrap(),
    ))
}

/// Starts the setup of the account's regular Bonsai key `index`.
pub fn key_setup(account: u32, index: u32) -> Result<KeySetup, AppSW> {
    with_seeds(account, index, KeySetup::new)
}

/// The account's regular Bonsai key `index`, with the root of `public_key`. The caller must have
/// checked the public key's tag, which is what makes its root trusted. Refuses a public key whose
/// public seed is not this key's.
pub fn signing_key(account: u32, index: u32, public_key: &[u8; 2 * N]) -> Result<Key, AppSW> {
    let (pk_seed, root) = public_key.split_at(N);
    let key = with_seeds(account, index, |secret, pk_seed| {
        Key::with_root(secret, pk_seed, root.try_into().unwrap())
    })?;
    if key.pk_seed()[..] != *pk_seed {
        return Err(AppSW::IncorrectData);
    }
    Ok(key)
}

/// Checks `tag` against key `index` of `account` and its public key, in constant time.
pub fn check_tag(
    account: u32,
    index: u32,
    public_key: &[u8; 2 * N],
    tag: &[u8; TAG_BYTES],
) -> Result<(), AppSW> {
    let expected = tag_of(account, index, public_key)?;
    let difference = expected
        .iter()
        .zip(tag)
        .fold(0, |acc, (a, b)| acc | (a ^ b));
    if difference != 0 {
        return Err(AppSW::IncorrectData);
    }
    Ok(())
}

/// The tag over key `index` of `account` and its public key: BLAKE2b-512 keyed by the account's tag
/// key, truncated. Only a device holding this seed can make it, so a later command that carries
/// the public key and its tag shows the device set that key up.
pub fn tag_of(
    account: u32,
    index: u32,
    public_key: &[u8; 2 * N],
) -> Result<[u8; TAG_BYTES], AppSW> {
    let tag_key = cryptovalue(&*scope_key(account)?, 0, TAG_KEY_TAG)?;
    let mut mac = Blake2b::keyed(&tag_key[..32]);
    for part in [
        TAG_LABEL,
        &account.to_be_bytes(),
        &index.to_be_bytes(),
        public_key,
    ] {
        mac.update(part);
    }
    let mut mac = mac.finalize();
    let tag = mac[..TAG_BYTES].try_into().unwrap();
    mac.zeroize();
    Ok(tag)
}
