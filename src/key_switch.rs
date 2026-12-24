//! The key switch: registering a Bonsai (post-quantum) key that can spend an account's funds. The
//! spending key can still spend them, and both come from the seed.
//!
//! The wallet sends the unsigned transaction and the notes of its JoinSplits, in the encoding of
//! Vizor's key switch demo (`HWKS`, version 5). This checks that the transaction is the one those
//! notes make for this account, and that it registers this device's own key. Once the user approves
//! it, [`prove`] has a second app make the proof, which takes about an hour and most of the RAM.
//!
//! No ZIP defines a JoinSplit bundle yet. The bundle's type, its flags and the consensus branch id
//! below are the demo chain's.

use arrayvec::ArrayVec;
use ledger_device_sdk::ecc::Secret;
use ledger_device_sdk::hash::{HashInit as _, blake2::Blake2b_256};
use ledger_device_sdk::log::error;
use ledger_device_sdk::sys::{
    nbgl_screenReset, os_lib_call, setjmp, try_context_s, try_context_set,
};
use ledger_zcash_crypto::bonsai::{BONSAI_PUBLIC_KEY_SIZE, bonsai_public_key};
use ledger_zcash_crypto::orchard::{
    ORCHARD_ENC_CIPHERTEXT_SIZE, ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE, ORCHARD_NOTE_PLAINTEXT_SIZE,
    ORCHARD_RAW_ADDRESS_SIZE, OrchardOutput, ValidatedRecipient, is_v3_output,
    spend_nullifier_v3_for_recipient,
};
use ledger_zcash_crypto::{DiversifiedBase, prf_expand};
use orchard::keys::Scope;
use zeroize::Zeroizing;

use crate::AppSW;
use crate::consts::{UNHARDENED_MASK, ZCASH_BIP44_COIN_TYPE, ZIP32_PURPOSE};
use crate::utils::bip32_path::Bip32Path;
use crate::utils::blake2b_256_pers::Blake2b256Personalization as _;
use crate::utils::secure_memcmp;
use crate::zip32::{
    RetainedOrchardFvk, derive_orchard_fvk_from_sk, derive_orchard_sk_bytes,
    map_ledger_crypto_error,
};

/// The most bytes a request may have, for one JoinSplit of five notes or two of two.
pub const MAX_REQUEST_SIZE: usize = 4608;
/// The most notes a request of that size can spend, or make.
const MAX_NOTES: usize = 5;

/// What every message between the wallet and the device starts with.
const MAGIC: &[u8] = b"HWKS\x05";
const PAIR_REQUEST: u8 = 1;
const PAIR_RESPONSE: u8 = 2;
const KEY_SWITCH_REQUEST: u8 = 3;
/// Bytes of the answer to a pairing: the viewing key, the trapdoor and the Bonsai public key.
pub const PAIR_RESPONSE_SIZE: usize = MAGIC.len() + 1 + 96 + 32 + BONSAI_PUBLIC_KEY_SIZE;

/// The v7 transaction header with the overwintered bit, its version group and the branch id.
const TX_HEADER: [u32; 3] = [7 | 1 << 31, 0x8787_a320, BRANCH_ID];
const BRANCH_ID: u32 = 0x4a53_0001;
/// The type and variant of the JoinSplit and the fee bundles, each a compactSize.
const JOINSPLIT_BUNDLE: &[u8] = &[4, 3];
const FEE_BUNDLE: &[u8] = &[5, 0];
/// The highest fee a key switch may pay, in zatoshis: 0.001 ZEC, ten times what the demo pays.
const MAX_FEE: u64 = 100_000;
/// The JoinSplit bundle's flags for a key switch by a hardware wallet.
const KEY_SWITCH_FLAGS: u8 = 3;

/// Domains of the account's hardware wallet secrets, each `PRF^expand_sk` of one of these.
const TRAPDOOR_DOMAIN: u8 = 0xfd;
const BONSAI_SECRET_DOMAIN: u8 = 0xf0;
const BONSAI_SEED_DOMAIN: u8 = 0xf1;
/// The domain of the tag on a call to the second app, over the key switch to prove.
const CALL_TAG_DOMAIN: u8 = 0xf2;
/// The domain of the key commitment, `PRF^expand` under the trapdoor.
const KEY_COMMITMENT_DOMAIN: u8 = 0xfe;

/// Refuses a request that the wallet got wrong. The host only learns the status word.
fn refused(why: &str) -> AppSW {
    error!("Key switch refused: {}", why);
    AppSW::IncorrectData
}

/// What the device answers a request with.
pub enum Request<'a> {
    /// Share what a wallet needs to watch the account and build its transactions.
    Pair,
    /// Check, show and prove this key switch.
    KeySwitch {
        transaction: &'a [u8],
        notes: &'a [u8],
    },
}

impl<'a> Request<'a> {
    /// Reads a request, up to the contents of a key switch's two parts.
    pub fn parse(request: &'a [u8]) -> Result<Self, AppSW> {
        let mut reader = Reader(request);
        reader.expect(MAGIC)?;
        match reader.byte()? {
            PAIR_REQUEST => {
                reader.finish()?;
                Ok(Self::Pair)
            }
            KEY_SWITCH_REQUEST => {
                let length = u32::from_le_bytes(*reader.array()?);
                Ok(Self::KeySwitch {
                    transaction: reader.take(length as usize)?,
                    notes: reader.0,
                })
            }
            _ => Err(refused("unknown request")),
        }
    }
}

/// Reads bytes front to back. Every number has one encoding.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The next `length` bytes.
    fn take(&mut self, length: usize) -> Result<&'a [u8], AppSW> {
        let (taken, rest) = self
            .0
            .split_at_checked(length)
            .ok_or_else(|| refused("truncated"))?;
        self.0 = rest;
        Ok(taken)
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], AppSW> {
        self.take(N)?
            .try_into()
            .map_err(|_| AppSW::TechnicalProblem)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, AppSW> {
        Ok(self.array::<1>()?[0])
    }

    /// Takes bytes that can only be `expected`.
    fn expect(&mut self, expected: &[u8]) -> Result<(), AppSW> {
        if self.take(expected.len())? != expected {
            return Err(refused("not the expected encoding"));
        }
        Ok(())
    }

    /// The next bundle of a transaction's effecting or authorizing data, which must be the
    /// JoinSplit bundle and the only one.
    fn joinsplit_bundle(&mut self) -> Result<Reader<'a>, AppSW> {
        self.expect(&[1])?;
        self.expect(JOINSPLIT_BUNDLE)?;
        let length = match self.byte()? {
            0xfd => match u16::from_le_bytes(*self.array()?) {
                0..=0xfc => return Err(refused("not the shortest length")),
                length => length.into(),
            },
            0xfe.. => return Err(refused("a bundle is too long")),
            length => length.into(),
        };
        Ok(Reader(self.take(length)?))
    }

    /// Refuses bytes that are left over.
    fn finish(self) -> Result<(), AppSW> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(refused("trailing bytes"))
        }
    }
}

/// The account's keys that a request is answered with or checked against.
pub struct Keys {
    viewing_key: RetainedOrchardFvk,
    trapdoor: Zeroizing<[u8; 32]>,
    public_key: [u8; BONSAI_PUBLIC_KEY_SIZE],
}

impl Keys {
    /// Derives the keys of account 0. The Bonsai public key takes a while to work out, so a caller
    /// that has it from before passes it in `public_key`. Otherwise it is left there, and
    /// `stay_responsive` is called as it is built.
    #[inline(never)]
    pub fn derive(
        public_key: &mut Option<[u8; BONSAI_PUBLIC_KEY_SIZE]>,
        stay_responsive: &mut dyn FnMut(),
    ) -> Result<Self, AppSW> {
        let sk = spending_key()?;
        let viewing_key = RetainedOrchardFvk::new(derive_orchard_fvk_from_sk(&sk)?);
        let key: &[u8; 32] = sk
            .as_ref()
            .try_into()
            .map_err(|_| AppSW::TechnicalProblem)?;

        let public_key = match public_key {
            Some(public_key) => *public_key,
            None => *public_key.insert(derive_public_key(key, stay_responsive)?),
        };
        Ok(Self {
            viewing_key,
            trapdoor: secret(key, TRAPDOOR_DOMAIN)?,
            public_key,
        })
    }

    /// The answer to a wallet that pairs.
    pub fn pair_response(&self) -> [u8; PAIR_RESPONSE_SIZE] {
        let viewing_key = Zeroizing::new(self.viewing_key.to_bytes());
        let mut response = [0; PAIR_RESPONSE_SIZE];
        let mut rest = &mut response[..];
        for part in [
            MAGIC,
            &[PAIR_RESPONSE],
            &*viewing_key,
            &*self.trapdoor,
            &self.public_key,
        ] {
            let (to, after) = rest.split_at_mut(part.len());
            to.copy_from_slice(part);
            rest = after;
        }
        response
    }

    /// Whether `commitment` is this device's key commitment.
    fn is_commitment(&self, commitment: &[u8; 64]) -> Result<bool, AppSW> {
        let viewing_key = Zeroizing::new(self.viewing_key.to_bytes());
        let own = prf_expand(
            &self.trapdoor,
            KEY_COMMITMENT_DOMAIN,
            &[&*viewing_key, &self.public_key],
        )
        .map_err(map_ledger_crypto_error)?;
        Ok(secure_memcmp(&*own, commitment))
    }

    /// The account's incoming viewing key for `scope`.
    #[inline(never)]
    fn incoming(&self, scope: Scope) -> Result<Zeroizing<[u8; 32]>, AppSW> {
        let key = self
            .viewing_key
            .to_ivk_ledger(scope)
            .map_err(map_ledger_crypto_error)?;
        let key = Zeroizing::new(key.to_bytes());
        let mut ivk = Zeroizing::new([0; 32]);
        ivk.copy_from_slice(&key[32..]);
        Ok(ivk)
    }
}

/// The spending key of account 0.
fn spending_key() -> Result<Secret<32>, AppSW> {
    const HARDENED: u32 = !UNHARDENED_MASK;
    let path = [
        HARDENED | ZIP32_PURPOSE,
        HARDENED | ZCASH_BIP44_COIN_TYPE,
        HARDENED,
    ];
    derive_orchard_sk_bytes(&Bip32Path::try_from(&path[..])?)
}

/// The first `N` bytes of `PRF^expand_sk([domain])`.
fn secret<const N: usize>(sk: &[u8; 32], domain: u8) -> Result<Zeroizing<[u8; N]>, AppSW> {
    let expanded = prf_expand(sk, domain, &[]).map_err(map_ledger_crypto_error)?;
    let mut secret = Zeroizing::new([0; N]);
    secret.copy_from_slice(&expanded[..N]);
    Ok(secret)
}

/// The Bonsai public key of the account with spending key `sk`.
#[inline(never)]
fn derive_public_key(
    sk: &[u8; 32],
    stay_responsive: &mut dyn FnMut(),
) -> Result<[u8; BONSAI_PUBLIC_KEY_SIZE], AppSW> {
    let bonsai_secret = secret(sk, BONSAI_SECRET_DOMAIN)?;
    let seed = secret(sk, BONSAI_SEED_DOMAIN)?;
    bonsai_public_key(&bonsai_secret, &seed, |leaf| {
        if leaf.is_multiple_of(16) {
            stay_responsive();
        }
    })
    .map_err(map_ledger_crypto_error)
}

/// Who an output pays.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Payee {
    /// An internal address of the account.
    Change,
    /// An external address of the account.
    Own,
}

/// An output with value.
pub struct ReviewedOutput {
    pub address: [u8; ORCHARD_RAW_ADDRESS_SIZE],
    pub value: u64,
    pub payee: Payee,
}

/// A key switch that was checked, as the user reviews it. Notes of no value only fill the places
/// that a JoinSplit's size leaves over, so they are not here.
pub struct Review {
    pub inputs: ArrayVec<u64, MAX_NOTES>,
    pub outputs: ArrayVec<ReviewedOutput, MAX_NOTES>,
    pub fee: u64,
    pub expiry_height: u32,
    /// What the second app needs once the user approves.
    pub to_prove: KeySwitch,
}

/// The JoinSplits' parts of the transaction id: the compact parts, the memos and the rest.
struct EffectHashers {
    compact: Blake2b_256,
    memos: Blake2b_256,
    rest: Blake2b_256,
}

/// Checks a key switch against `keys` and works out its SigHash.
///
/// Refuses anything but the one encoding of a transaction that registers this device's key and
/// whose JoinSplits are the ones `notes` make, spend only the account's notes, each once, pay only
/// the account, and release exactly the fee, of [`MAX_FEE`] at most. Calls `stay_responsive` before
/// each note.
#[inline(never)]
pub fn check(
    keys: &Keys,
    transaction: &[u8],
    notes: &[u8],
    stay_responsive: &mut dyn FnMut(),
) -> Result<Review, AppSW> {
    let mut transaction = Reader(transaction);
    let mut notes = Reader(notes);

    for word in TX_HEADER {
        transaction.expect(&word.to_le_bytes())?;
    }
    let expiry_height = u32::from_le_bytes(*transaction.array()?);
    let header_hash = hash(
        b"ZTxIdHeadersH_v7",
        &[
            TX_HEADER.map(u32::to_le_bytes).as_flattened(),
            &expiry_height.to_le_bytes(),
        ],
    )?;
    let (fee, deltas_hash) = parse_deltas(&mut transaction)?;

    let mut effecting = transaction.joinsplit_bundle()?;
    let mut hashers = EffectHashers {
        compact: hasher(b"ZTxIdIrnJSplCHsh")?,
        memos: hasher(b"ZTxIdIrnJSplMHsh")?,
        rest: hasher(b"ZTxIdIrnJSplNHsh")?,
    };
    let count = notes.byte()?;
    // The transaction's count is a compactSize, which this many JoinSplits could not reach.
    if count == 0 || count >= 0xfd {
        return Err(refused("no JoinSplit"));
    }
    effecting.expect(&[count])?;

    let ivks = [
        keys.incoming(Scope::External)?,
        keys.incoming(Scope::Internal)?,
    ];
    let mut review = Review {
        inputs: ArrayVec::new(),
        outputs: ArrayVec::new(),
        fee,
        expiry_height,
        to_prove: KeySwitch {
            public_key: keys.public_key,
            sighash: [0; 32],
        },
    };
    let mut nullifiers = ArrayVec::new();
    let mut released = 0i128;
    for _ in 0..count {
        released += check_joinsplit(
            keys,
            &ivks,
            &mut effecting,
            &mut notes,
            &mut hashers,
            &mut nullifiers,
            &mut review,
            stay_responsive,
        )?;
    }
    notes.finish()?;
    if released != i128::from(fee) {
        return Err(refused("the fee isn't what the JoinSplits release"));
    }

    let flags_and_commitment = effecting.0;
    effecting.expect(&[KEY_SWITCH_FLAGS])?;
    if !keys.is_commitment(effecting.array()?)? {
        return Err(refused("not this device's key commitment"));
    }
    effecting.finish()?;

    // The tree root, which the SigHash doesn't cover, and the length of the missing proof.
    let mut authorizing = transaction.joinsplit_bundle()?;
    authorizing.take(32)?;
    authorizing.expect(&[0])?;
    authorizing.finish()?;
    transaction.finish()?;

    let effects_hash = hash(
        b"ZTxIdIrnJSpl_Hsh",
        &[
            &finish(hashers.compact)?,
            &finish(hashers.memos)?,
            &finish(hashers.rest)?,
            flags_and_commitment,
        ],
    )?;
    review.to_prove.sighash = sighash(&header_hash, &deltas_hash, &effects_hash)?;
    Ok(review)
}

/// Reads the value pool deltas, which are what the JoinSplits release and the fee that takes it.
/// Returns the fee and the deltas' hash.
fn parse_deltas(transaction: &mut Reader<'_>) -> Result<(u64, [u8; 32]), AppSW> {
    let count = transaction.byte()?;
    let start = transaction.0;
    let fee = match count {
        // Deltas of zero are left out.
        0 => 0,
        2 => {
            transaction.expect(JOINSPLIT_BUNDLE)?;
            let released = i64::from_le_bytes(*transaction.array()?);
            transaction.expect(FEE_BUNDLE)?;
            let fee = u64::try_from(released)
                .ok()
                .filter(|fee| (1..=MAX_FEE).contains(fee))
                .ok_or_else(|| refused("no fee, or too large a fee"))?;
            transaction.expect(&(-released).to_le_bytes())?;
            fee
        }
        _ => return Err(refused("not the JoinSplits' and the fee's deltas")),
    };
    let deltas = &start[..start.len() - transaction.0.len()];
    Ok((fee, hash(b"ZTxIdVPDeltaHash", &[deltas])?))
}

/// Checks the next JoinSplit of `effecting` against the next of `notes`, and adds what it hashes to
/// and what the user sees. Returns the value it releases.
#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "each is what one JoinSplit reads or adds to"
)]
fn check_joinsplit<'a>(
    keys: &Keys,
    ivks: &[Zeroizing<[u8; 32]>; 2],
    effecting: &mut Reader<'a>,
    notes: &mut Reader<'_>,
    hashers: &mut EffectHashers,
    nullifiers: &mut ArrayVec<&'a [u8; 32], MAX_NOTES>,
    review: &mut Review,
    stay_responsive: &mut dyn FnMut(),
) -> Result<i128, AppSW> {
    let size = notes.byte()?;
    if size != 2 && size != 5 {
        return Err(refused("no JoinSplit has that many notes"));
    }
    effecting.expect(&[size])?;
    let first = nullifiers.len();
    let mut balance = 0i128;

    for _ in 0..size {
        stay_responsive();
        let nullifier = effecting.array()?;
        let value = check_input(keys, ivks, nullifier, notes)?;
        if nullifiers.contains(&nullifier) {
            return Err(refused("a note is spent twice"));
        }
        nullifiers
            .try_push(nullifier)
            .map_err(|_| refused("too many notes"))?;
        update(&mut hashers.compact, nullifier)?;
        if value != 0 {
            review.inputs.push(value);
        }
        balance += i128::from(value);
    }
    let value_balance = effecting.array()?;
    update(&mut hashers.rest, &[size])?;
    update(&mut hashers.rest, value_balance)?;

    for i in 0..usize::from(size) {
        stay_responsive();
        let output = OrchardOutput {
            cmx: effecting.array()?,
            ephemeral_key: effecting.array()?,
            enc_ciphertext: effecting.take(ORCHARD_ENC_CIPHERTEXT_SIZE)?,
        };
        let address = notes.array()?;
        let value = u64::from_le_bytes(*notes.array()?);
        // Output i's rho is the nullifier of input i.
        if !is_v3_output(
            &output,
            address,
            value,
            nullifiers[first + i],
            notes.array()?,
        )
        .map_err(|_| refused("an invalid output"))?
        {
            return Err(refused("an output isn't the one its note makes"));
        }
        let (compact, rest) = output
            .enc_ciphertext
            .split_at(ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE);
        let (memo, rest) =
            rest.split_at(ORCHARD_NOTE_PLAINTEXT_SIZE - ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE);
        for part in [&output.cmx[..], output.ephemeral_key, compact] {
            update(&mut hashers.compact, part)?;
        }
        update(&mut hashers.memos, memo)?;
        update(&mut hashers.rest, rest)?;
        if value != 0 {
            let payee = match recipient(ivks, address)? {
                Some((_, Scope::Internal)) => Payee::Change,
                Some((_, Scope::External)) => Payee::Own,
                None => return Err(refused("an output pays someone else")),
            };
            review.outputs.push(ReviewedOutput {
                address: *address,
                value,
                payee,
            });
        }
        balance -= i128::from(value);
    }
    if balance != i128::from(i64::from_le_bytes(*value_balance)) {
        return Err(refused("a value balance isn't its notes'"));
    }
    Ok(balance)
}

/// Checks that the next of `notes` is one of the account's with `nullifier`, and returns its value.
#[inline(never)]
fn check_input(
    keys: &Keys,
    ivks: &[Zeroizing<[u8; 32]>; 2],
    nullifier: &[u8; 32],
    notes: &mut Reader<'_>,
) -> Result<u64, AppSW> {
    let (owner, _) =
        recipient(ivks, notes.array()?)?.ok_or_else(|| refused("an input isn't the account's"))?;
    let value = u64::from_le_bytes(*notes.array()?);
    let (rho, rseed) = (notes.array()?, notes.array()?);
    let viewing_key = Zeroizing::new(keys.viewing_key.to_bytes());
    let nk = Zeroizing::new(
        *viewing_key[32..]
            .first_chunk()
            .ok_or(AppSW::TechnicalProblem)?,
    );
    let own = spend_nullifier_v3_for_recipient(&nk, &owner, value, rho, rseed)
        .map_err(|_| refused("an invalid input"))?;
    if !secure_memcmp(&own, nullifier) {
        return Err(refused("a nullifier isn't its note's"));
    }
    Ok(value)
}

/// Which of the account's scopes `address` belongs to, with its checked parts, or `None` when it is
/// someone else's. Tries both keys either way.
#[inline(never)]
fn recipient(
    ivks: &[Zeroizing<[u8; 32]>; 2],
    address: &[u8; ORCHARD_RAW_ADDRESS_SIZE],
) -> Result<Option<(ValidatedRecipient, Scope)>, AppSW> {
    let (diversifier, pk_d) = address
        .split_first_chunk::<11>()
        .ok_or(AppSW::TechnicalProblem)?;
    let pk_d = pk_d.try_into().map_err(|_| AppSW::TechnicalProblem)?;
    let base = DiversifiedBase::derive(diversifier).map_err(map_ledger_crypto_error)?;
    let mut found = None;
    for (ivk, scope) in ivks.iter().zip([Scope::External, Scope::Internal]) {
        let recipient =
            ValidatedRecipient::from_ivk(ivk, &base, pk_d).map_err(map_ledger_crypto_error)?;
        found = found.or(recipient.map(|recipient| (recipient, scope)));
    }
    Ok(found)
}

/// The signature hash (ZIP 248's variant 0 for the JoinSplit bundle), from the hashes of the
/// transaction's parts.
#[inline(never)]
fn sighash(header: &[u8; 32], deltas: &[u8; 32], effects: &[u8; 32]) -> Result<[u8; 32], AppSW> {
    let bundles = hash(b"ZTxIdEffBnd_Hash", &[JOINSPLIT_BUNDLE, effects])?;
    let mut personalization = *b"ZcashTxHash_\0\0\0\0";
    personalization[12..].copy_from_slice(&BRANCH_ID.to_le_bytes());
    let txid = hash(&personalization, &[header, deltas, &bundles])?;
    hash(
        b"ZcashSigHash_v7_",
        &[
            &[0],
            &txid,
            // There are no transparent inputs of either kind.
            &hash(b"ZTxTrAmountsHash", &[])?,
            &hash(b"ZTxTrScriptsHash", &[])?,
            &hash(b"ZTxPqSpentOutHsh", &[])?,
            JOINSPLIT_BUNDLE,
        ],
    )
}

/// A BLAKE2b-256 state under `personalization`.
fn hasher(personalization: &[u8; 16]) -> Result<Blake2b_256, AppSW> {
    let mut hasher = Blake2b_256::default();
    hasher
        .init_with_perso(personalization)
        .map_err(|_| AppSW::TechnicalProblem)?;
    Ok(hasher)
}

/// Adds `bytes` to `hasher`.
fn update(hasher: &mut Blake2b_256, bytes: &[u8]) -> Result<(), AppSW> {
    hasher.update(bytes).map_err(|_| AppSW::TechnicalProblem)
}

/// What `hasher` has come to.
fn finish(mut hasher: Blake2b_256) -> Result<[u8; 32], AppSW> {
    let mut digest = [0; 32];
    hasher
        .finalize(&mut digest)
        .map_err(|_| AppSW::TechnicalProblem)?;
    Ok(digest)
}

/// BLAKE2b-256 of `parts` under `personalization`.
#[inline(never)]
fn hash(personalization: &[u8; 16], parts: &[&[u8]]) -> Result<[u8; 32], AppSW> {
    let mut hasher = hasher(personalization)?;
    for part in parts {
        update(&mut hasher, part)?;
    }
    finish(hasher)
}

/// The key switch that the second app proves: `key_switch_t` in that app's `call.h`. It derives the
/// spending key itself, so nothing here is secret.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeySwitch {
    pub public_key: [u8; BONSAI_PUBLIC_KEY_SIZE],
    pub sighash: [u8; 32],
}

impl KeySwitch {
    /// Vouches for this key switch to the second app, which can't tell what the SigHash is of or
    /// which app calls it. Only for one that was checked and that the user approved.
    #[inline(never)]
    pub fn vouch(self) -> Result<VouchedKeySwitch, AppSW> {
        let sk = spending_key()?;
        let key = sk
            .as_ref()
            .try_into()
            .map_err(|_| AppSW::TechnicalProblem)?;
        let expanded = prf_expand(key, CALL_TAG_DOMAIN, &[&self.public_key, &self.sighash])
            .map_err(map_ledger_crypto_error)?;
        let mut tag = [0; CALL_TAG_SIZE];
        tag.copy_from_slice(&expanded[..CALL_TAG_SIZE]);
        Ok(VouchedKeySwitch {
            key_switch: self,
            tag,
            result: 0,
        })
    }
}

/// Bytes of a call's tag.
const CALL_TAG_SIZE: usize = 32;

/// A key switch that the user approved, with the tag that shows the second app so:
/// `call_parameters_t` in that app's `call.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VouchedKeySwitch {
    key_switch: KeySwitch,
    tag: [u8; CALL_TAG_SIZE],
    /// The second app sets this to 1 once it has made the proof.
    result: u32,
}

/// The second app's name, which is how the operating system finds it.
const PROOF_APP: [u8; 15] = *b"Hinoki binding\0";
/// What Ledger's own apps give as a library call's identifier.
const CALL_ID: u32 = 0x100;
/// The command that only returns.
const CALL_CHECK_PRESENCE: u32 = 0x4b53_0000;
/// The command that proves a key switch, with a [`VouchedKeySwitch`].
const CALL_PROVE_KEY_SWITCH: u32 = 0x4b53_0003;

/// `os_lib_call`, returning the exception it ended with, or 0. This is C's `TRY`, which Rust has no
/// form of: an exception that nothing catches closes the app.
///
/// # Safety
/// As for `os_lib_call`: `call` has the called app's name and then what that app takes.
#[unsafe(naked)]
unsafe extern "C" fn try_lib_call(call: *mut u32) -> u32 {
    core::arch::naked_asm!(
        "push {{r4, lr}}",
        "sub sp, #{size}",
        "mov r4, r0",
        "mov r0, sp",
        "bl {setjmp}",
        "cmp r0, #0",
        "bne 1f",
        "mov r0, sp",
        "bl {try_context_set}",
        "str r0, [sp, #{previous}]",
        "mov r0, r4",
        "bl {os_lib_call}",
        "movs r0, #0",
        // Here again with the exception, if there is one.
        "1:",
        "mov r4, r0",
        "ldr r0, [sp, #{previous}]",
        "bl {try_context_set}",
        "mov r0, r4",
        "add sp, #{size}",
        "pop {{r4, pc}}",
        size = const size_of::<try_context_s>(),
        previous = const core::mem::offset_of!(try_context_s, previous),
        setjmp = sym setjmp,
        try_context_set = sym try_context_set,
        os_lib_call = sym os_lib_call,
    )
}

/// Whether the second app is installed. It returns at once from this call and changes nothing.
pub fn is_proof_app_installed() -> bool {
    let name = PROOF_APP;
    let mut call = [name.as_ptr() as u32, CALL_ID, CALL_CHECK_PRESENCE, 0, 0];
    // SAFETY: the call's one pointer is to this frame, which outlives it.
    unsafe { try_lib_call(call.as_mut_ptr()) == 0 }
}

/// Has the second app prove `vouched`, and leaves this app after.
///
/// The second app takes over the RAM, the screen and the link to the host until the proof is done,
/// so nothing of this app is left to go back to.
#[inline(never)]
pub fn prove(vouched: &VouchedKeySwitch) -> ! {
    // The callee clears this app's static memory, so what it reads is on the stack.
    let name = PROOF_APP;
    let mut parameters = *vouched;
    let mut call = [
        name.as_ptr() as u32,
        CALL_ID,
        CALL_PROVE_KEY_SWITCH,
        0,
        &raw mut parameters as u32,
    ];
    // SAFETY: the call's pointers are to this frame, which outlives it. No static is read after it.
    // The screen's callbacks are this app's, so it is reset first, as the Exchange app does.
    unsafe {
        nbgl_screenReset();
        os_lib_call(call.as_mut_ptr());
    }
    ledger_device_sdk::sys::exit_app(0)
}
