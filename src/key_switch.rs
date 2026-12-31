//! The key switch: moving an account's notes to addresses that commit to a Bonsai (post-quantum)
//! key, which comes from the seed as the spending key does. And the payments from those addresses.
//!
//! The wallet sends the notes that the transaction spends and makes. [`build`] makes the transaction
//! from them with this account's keys, as the wallet does, so nothing is proved or signed but what
//! the user reviews. For a key switch it also checks that all of it goes to addresses of this
//! device's own Bonsai key. Once the user approves a key switch, [`prove`] has a second app make the
//! proof, which takes most of the RAM. Once they approve a payment, [`sign_payment`] signs it with the
//! Bonsai key.
//!
//! No ZIP defines these bundles yet. Their types, the JoinSplits' tag and the consensus branch id
//! below are those of Vizor's key switch demo and its chain.

use arrayvec::ArrayVec;
use ledger_device_sdk::ecc::Secret;
use ledger_device_sdk::hash::{HashInit as _, blake2::Blake2b_256};
use ledger_device_sdk::log::error;
use ledger_device_sdk::sys::{
    nbgl_screenReset, os_lib_call, setjmp, try_context_s, try_context_set,
};
use ledger_zcash_crypto::bonsai::{
    BONSAI_PUBLIC_KEY_SIZE, BONSAI_SAVED_KEY_SIZE, BONSAI_SECRET_SIZE, BONSAI_SEED_SIZE,
    BONSAI_SIGNATURE_SIZE, BonsaiPublicKey, bonsai_public_key, bonsai_rivk, bonsai_sign,
};
use ledger_zcash_crypto::orchard::{
    JoinSplitOutput, ORCHARD_MEMO_SIZE, ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE,
    ORCHARD_RAW_ADDRESS_SIZE, ValidatedRecipient, joinsplit_output, spend_nullifier_for_recipient,
    spend_nullifier_v3_for_recipient, unused_orchard_input,
};
use ledger_zcash_crypto::{
    DiversifiedBase, orchard_dk_ovk, orchard_ivk, orchard_rivk_internal, prf_expand,
};
use orchard::keys::{IncomingViewingKey, Scope};
use zcash_protocol::value::MAX_MONEY;
use zeroize::Zeroizing;

use crate::AppSW;
use crate::consts::{
    UA_SHIELDED_RECEIVER_LEN, UA_TRANSPARENT_RECEIVER_LEN, UNHARDENED_MASK, ZCASH_BIP44_COIN_TYPE,
    ZIP32_PURPOSE,
};
use crate::parser::{
    UserAddressReceivers, ZCASH_MEMO_EMPTY_TAG, memo_display, parse_user_address_extension,
};
use crate::settings::{BONSAI_KEY_TAG_SIZE, Settings};
use crate::tx::TxOutputMemo;
use crate::utils::bip32_path::Bip32Path;
use crate::utils::blake2b_256_pers::Blake2b256Personalization as _;
use crate::utils::secure_memcmp;
use crate::zip32::{
    RetainedOrchardFvk, derive_orchard_fvk_from_sk, derive_orchard_sk_bytes,
    map_ledger_crypto_error,
};

/// The most proofs that a wallet makes for one transaction: one for each JoinSplit and, in a key
/// switch, one for every ten Orchard notes. Nodes relay no transaction with more.
const MAX_PROOFS: usize = 3;
/// The most notes that one of those spends and makes.
const MAX_INPUTS: usize = 10;
const MAX_OUTPUTS: usize = 5;
/// The most outputs with value that a transaction may have. It bounds the stack that a review takes.
const MAX_REVIEWED_OUTPUTS: usize = 6;

/// Bytes of a note that is spent: its address, value, `rho` and `rseed`.
const INPUT_SIZE: usize = ORCHARD_RAW_ADDRESS_SIZE + 8 + 32 + 32;
/// The most bytes of a note that is made: its address, value, `rseed` and payload hash, the extension
/// block with the receivers that a transparent and a Sapling address add, and the length of its memo.
const MAX_OUTPUT_SIZE: usize = ORCHARD_RAW_ADDRESS_SIZE
    + 8
    + 32
    + 32
    + (1 + 2 + 1 + UA_TRANSPARENT_RECEIVER_LEN + 1 + UA_SHIELDED_RECEIVER_LEN)
    + 2;
/// The most bytes a request may have, which a key switch with [`MAX_PROOFS`] JoinSplits and a memo
/// takes. A payment, which has fewer notes, has room for more memos.
pub const MAX_REQUEST_SIZE: usize = 1
    + 4
    + 1
    + MAX_PROOFS * (2 + MAX_INPUTS * INPUT_SIZE + 2 * MAX_OUTPUT_SIZE)
    + ORCHARD_MEMO_SIZE
    + 1;

/// What a request to prepare a key switch starts with. The others start with [`Kind::tag`].
const PREPARE_REQUEST: u8 = 0;
/// Bytes of the answer to [`Request::Prepare`]: the trapdoor secret and the Bonsai public key.
pub const PREPARE_RESPONSE_SIZE: usize = 32 + BONSAI_PUBLIC_KEY_SIZE;

/// The v7 transaction header with the overwintered bit, its version group and the branch id.
const TX_HEADER: [u32; 3] = [7 | 1 << 31, 0x8787_a320, BRANCH_ID];
const BRANCH_ID: u32 = 0x3d9f_4c21;
/// The type and variant of the bundles, each a compactSize: a key switch's Orchard notes, the
/// JoinSplits and the fee.
const ORCHARD_BUNDLE: &[u8] = &[3, 1];
const JOINSPLIT_BUNDLE: &[u8] = &[4, 1];
const FEE_BUNDLE: &[u8] = &[5, 0];
/// The highest fee a transaction may pay, in zatoshis: 0.005 ZEC, about twice what nodes ask for the
/// largest.
const MAX_FEE: u64 = 500_000;
/// What a Bonsai signature of a payment is made under. The demo's circuit checks it.
const PAYMENT_CONTEXT: &[u8] = b"Zcash Ironwood spend";
/// Bytes of what a payment's signature signs: the SigHash, then the first of the inputs that it
/// authorizes and the one after the last.
pub const PAYMENT_MESSAGE_SIZE: usize = 32 + 2 + 2;

/// Domains of the account's hardware wallet secrets, each `PRF^expand_sk` of one of these.
const TRAPDOOR_SECRET_DOMAIN: u8 = 0xfd;
const BONSAI_SECRET_DOMAIN: u8 = 0xf0;
const BONSAI_SEED_DOMAIN: u8 = 0xf1;
/// The domain of the tag on a call to the second app, over the key switch to prove.
const CALL_TAG_DOMAIN: u8 = 0xf2;
/// The domain of the tag on the saved Bonsai public key.
const SAVED_KEY_DOMAIN: u8 = 0xf3;
/// The domain of a key switch's trapdoor, `PRF^expand` under the trapdoor secret.
const TRAPDOOR_DOMAIN: u8 = 0xfc;
/// The domain of the key commitment, `PRF^expand` under the trapdoor.
const KEY_COMMITMENT_DOMAIN: u8 = 0xfe;
/// Bytes that a key commitment binds beside the viewing key: a nullifier, then zeros.
const KEY_COMMITMENT_EXTRA_SIZE: usize = 36;

/// Refuses a request that the wallet got wrong. The host only learns the status word.
fn refused(why: &str) -> AppSW {
    error!("Key switch refused: {}", why);
    AppSW::IncorrectData
}

/// What a transaction does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Moves notes of the old addresses to the ones that commit to the account's Bonsai key. May pay
    /// anyone from them on the way.
    KeySwitch,
    /// Pays anyone from the latter.
    Payment,
}

impl Kind {
    /// The sizes that its JoinSplits may have: how many notes one spends, and how many it makes.
    const fn sizes(self) -> &'static [[u8; 2]] {
        match self {
            Self::KeySwitch => &[[10, 2]],
            Self::Payment => &[[2, 2], [5, 5]],
        }
    }

    /// The byte that marks it in the JoinSplit bundle, and in a request.
    const fn tag(self) -> u8 {
        match self {
            Self::KeySwitch => 3,
            Self::Payment => 1,
        }
    }
}

/// What the device answers a request with.
pub enum Request<'a> {
    /// Share what a wallet needs to build a key switch beside the account's viewing key, which it
    /// gets from `INS_GET_VK`.
    Prepare,
    /// Build and show the transaction that `notes` describes, then prove or sign it.
    Approve { kind: Kind, notes: &'a [u8] },
}

impl<'a> Request<'a> {
    /// Reads a request, up to a transaction's notes.
    pub fn parse(request: &'a [u8]) -> Result<Self, AppSW> {
        let mut reader = Reader(request);
        let tag = reader.byte()?;
        if tag == PREPARE_REQUEST {
            reader.finish()?;
            return Ok(Self::Prepare);
        }
        let kind = [Kind::KeySwitch, Kind::Payment]
            .into_iter()
            .find(|kind| kind.tag() == tag)
            .ok_or_else(|| refused("unknown request"))?;
        Ok(Self::Approve {
            kind,
            notes: reader.0,
        })
    }
}

/// Reads bytes front to back.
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

    /// The next note's value. No sum of a request's values overflows an `i64`, since each is at most
    /// all the money there is.
    fn value(&mut self) -> Result<u64, AppSW> {
        let value = u64::from_le_bytes(*self.array()?);
        if value > MAX_MONEY {
            return Err(refused("a note is worth more than there is"));
        }
        Ok(value)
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

/// The account's keys that a request is answered with.
pub struct Keys {
    /// `ak`, `nk` and `rivk` of the addresses whose notes a key switch spends.
    viewing_key: Zeroizing<[[u8; 32]; 3]>,
    /// What the trapdoor of each key switch's commitment comes from.
    trapdoor_secret: Zeroizing<[u8; 32]>,
    public_key: [u8; BONSAI_PUBLIC_KEY_SIZE],
}

/// The incoming and outgoing viewing keys of one of a viewing key's scopes.
struct ScopeKeys {
    scope: Scope,
    ivk: Zeroizing<[u8; 32]>,
    ovk: Zeroizing<[u8; 32]>,
}

impl Keys {
    /// Derives the keys of account 0. See [`public_key`] for when that takes a while, and calls
    /// `stay_responsive`.
    #[inline(never)]
    pub fn derive(stay_responsive: &mut dyn FnMut()) -> Result<Self, AppSW> {
        let sk = spending_key()?;
        let fvk = RetainedOrchardFvk::new(derive_orchard_fvk_from_sk(&sk)?);
        let mut viewing_key = Zeroizing::new([[0; 32]; 3]);
        viewing_key
            .as_flattened_mut()
            .copy_from_slice(&*Zeroizing::new(fvk.to_bytes()));
        let key: &[u8; 32] = sk
            .as_ref()
            .try_into()
            .map_err(|_| AppSW::TechnicalProblem)?;
        Ok(Self {
            viewing_key,
            trapdoor_secret: expand(key, TRAPDOOR_SECRET_DOMAIN, &[])?,
            public_key: public_key(key, stay_responsive)?.bytes,
        })
    }

    /// The answer to [`Request::Prepare`].
    pub fn prepare_response(&self) -> [u8; PREPARE_RESPONSE_SIZE] {
        let mut response = [0; PREPARE_RESPONSE_SIZE];
        let (trapdoor_secret, public_key) = response.split_at_mut(self.trapdoor_secret.len());
        trapdoor_secret.copy_from_slice(&*self.trapdoor_secret);
        public_key.copy_from_slice(&self.public_key);
        response
    }

    /// This device's key commitment for the key switch whose first nullifier is `first`.
    #[inline(never)]
    fn commitment(&self, first: &[u8; 32]) -> Result<[u8; 64], AppSW> {
        let mut extra = [0; KEY_COMMITMENT_EXTRA_SIZE];
        extra[..first.len()].copy_from_slice(first);
        let trapdoor: Zeroizing<[u8; 32]> =
            expand(&self.trapdoor_secret, TRAPDOOR_DOMAIN, &[&extra])?;
        let commitment = prf_expand(
            &trapdoor,
            KEY_COMMITMENT_DOMAIN,
            &[self.viewing_key.as_flattened(), &extra],
        )
        .map_err(map_ledger_crypto_error)?;
        Ok(*commitment)
    }

    /// The keys of both scopes of the addresses whose notes a key switch spends.
    fn old_scopes(&self) -> Result<[ScopeKeys; 2], AppSW> {
        self.scopes(&self.viewing_key[2])
    }

    /// The keys of both scopes of the addresses that commit to the device's Bonsai key.
    fn new_scopes(&self) -> Result<[ScopeKeys; 2], AppSW> {
        self.scopes(&*self.new_rivk()?)
    }

    /// The `rivk` of those addresses.
    fn new_rivk(&self) -> Result<Zeroizing<[u8; 32]>, AppSW> {
        let [ak, nk, _] = &*self.viewing_key;
        bonsai_rivk(&self.public_key, ak, nk).map_err(map_ledger_crypto_error)
    }

    /// The first of those addresses, which is the one to receive at.
    #[inline(never)]
    pub fn new_address(&self) -> Result<[u8; ORCHARD_RAW_ADDRESS_SIZE], AppSW> {
        let [ak, nk, _] = &*self.viewing_key;
        let rivk = self.new_rivk()?;
        let (dk, _) = orchard_dk_ovk(&rivk, ak, nk).map_err(map_ledger_crypto_error)?;
        let ivk = orchard_ivk(ak, nk, &rivk).map_err(map_ledger_crypto_error)?;
        let mut key = Zeroizing::new([[0; 32]; 2]);
        *key = [*dk, *ivk];
        let key = key.as_flattened().try_into().ok();
        let key = key.and_then(|key| IncomingViewingKey::from_bytes(key).into_option());
        let address = key
            .ok_or(AppSW::TechnicalProblem)?
            .address_at_ledger(0u32)
            .map_err(map_ledger_crypto_error)?;
        Ok(address.to_raw_address_bytes())
    }

    /// The keys of both scopes of the account's viewing key with `rivk`.
    #[inline(never)]
    fn scopes(&self, rivk: &[u8; 32]) -> Result<[ScopeKeys; 2], AppSW> {
        let [ak, nk, _] = &*self.viewing_key;
        let keys = |scope, rivk: &[u8; 32]| {
            Ok(ScopeKeys {
                scope,
                ivk: orchard_ivk(ak, nk, rivk)?,
                ovk: orchard_dk_ovk(rivk, ak, nk)?.1,
            })
        };
        let internal = orchard_rivk_internal(rivk, ak, nk).map_err(map_ledger_crypto_error)?;
        Ok([
            keys(Scope::External, rivk).map_err(map_ledger_crypto_error)?,
            keys(Scope::Internal, &internal).map_err(map_ledger_crypto_error)?,
        ])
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

/// The first `N` bytes of `PRF^expand_key([domain] || inputs)`.
fn expand<const N: usize>(
    key: &[u8; 32],
    domain: u8,
    inputs: &[&[u8]],
) -> Result<Zeroizing<[u8; N]>, AppSW> {
    let expanded = prf_expand(key, domain, inputs).map_err(map_ledger_crypto_error)?;
    let mut start = Zeroizing::new([0; N]);
    start.copy_from_slice(&expanded[..N]);
    Ok(start)
}

/// The Bonsai public key of the account with spending key `sk`.
///
/// It takes a while to work out, so it is saved for the next time, with a tag that only `sk` makes. A
/// saved one without that tag, such as that of another recovery phrase or passphrase, is not used, and
/// gives way to this account's. Calls `stay_responsive` as it works the key out.
#[inline(never)]
fn public_key(sk: &[u8; 32], stay_responsive: &mut dyn FnMut()) -> Result<BonsaiPublicKey, AppSW> {
    let mut saved = Settings.bonsai_key();
    let (key, tag) = saved
        .split_first_chunk_mut::<BONSAI_SAVED_KEY_SIZE>()
        .ok_or(AppSW::TechnicalProblem)?;
    let expected: Zeroizing<[u8; BONSAI_KEY_TAG_SIZE]> = expand(sk, SAVED_KEY_DOMAIN, &[key])?;
    if secure_memcmp(&*expected, tag) {
        return Ok(BonsaiPublicKey::from_saved(key));
    }

    let secret = expand(sk, BONSAI_SECRET_DOMAIN, &[])?;
    let seed: Zeroizing<[u8; BONSAI_SEED_SIZE]> = expand(sk, BONSAI_SEED_DOMAIN, &[])?;
    let public_key =
        bonsai_public_key(&secret, &seed, stay_responsive).map_err(map_ledger_crypto_error)?;
    *key = public_key.to_saved();
    let made: Zeroizing<[u8; BONSAI_KEY_TAG_SIZE]> = expand(sk, SAVED_KEY_DOMAIN, &[key])?;
    tag.copy_from_slice(&*made);
    Settings.set_bonsai_key(&saved);
    Ok(public_key)
}

/// Signs the payment with this [`Review::payment_message`] into `signature`, with account 0's Bonsai
/// key. Only for one that the user approved. Leaves no part of a signature behind when it fails.
#[inline(never)]
pub fn sign_payment(
    message: &[u8; PAYMENT_MESSAGE_SIZE],
    signature: &mut [u8; BONSAI_SIGNATURE_SIZE],
    stay_responsive: &mut dyn FnMut(),
) -> Result<(), AppSW> {
    let (secret, public_key) = {
        let sk = spending_key()?;
        let key = sk
            .as_ref()
            .try_into()
            .map_err(|_| AppSW::TechnicalProblem)?;
        let secret: Zeroizing<[u8; BONSAI_SECRET_SIZE]> = expand(key, BONSAI_SECRET_DOMAIN, &[])?;
        (secret, public_key(key, stay_responsive)?)
    };
    bonsai_sign(
        &secret,
        &public_key,
        PAYMENT_CONTEXT,
        message,
        signature,
        stay_responsive,
    )
    .map_err(map_ledger_crypto_error)
}

/// An output with value or a memo.
pub struct ReviewedOutput {
    pub address: [u8; ORCHARD_RAW_ADDRESS_SIZE],
    pub value: u64,
    /// Which scope of the account's Bonsai key the address is of, or `None` when it is someone
    /// else's. The internal one is for change.
    pub scope: Option<Scope>,
    /// What else the unified address has that the user entered, if the wallet sent it.
    pub receivers: Option<UserAddressReceivers>,
    /// Never on change.
    pub memo: Option<TxOutputMemo>,
}

/// The notes with value that a transaction spends from one pool.
pub struct Spent {
    pub notes: usize,
    pub value: u64,
}

impl Spent {
    const EMPTY: Self = Self { notes: 0, value: 0 };
}

/// A transaction as the user reviews it. Notes of no value and no memo only fill the places that a
/// proof's size leaves over, so they are not here. It is large for a stack, so [`build`] fills it in
/// place.
pub struct Review {
    pub ironwood: Spent,
    /// Only a key switch has any.
    pub orchard: Spent,
    pub outputs: ArrayVec<ReviewedOutput, MAX_REVIEWED_OUTPUTS>,
    /// Bytes of the outputs' memos, which take from the budget that [`memo_display`] keeps.
    memo_bytes: usize,
    pub fee: u64,
    pub expiry_height: u32,
    pub public_key: [u8; BONSAI_PUBLIC_KEY_SIZE],
    /// How many notes the JoinSplits spend, those of no value too.
    inputs: u16,
    /// What is proved or signed once the user approves.
    pub approving: Transaction,
}

impl Review {
    /// The place for one.
    pub const EMPTY: Self = Self {
        ironwood: Spent::EMPTY,
        orchard: Spent::EMPTY,
        outputs: ArrayVec::new_const(),
        memo_bytes: 0,
        fee: 0,
        expiry_height: 0,
        public_key: [0; BONSAI_PUBLIC_KEY_SIZE],
        inputs: 0,
        approving: Transaction {
            nullifier: [0; 32],
            sighash: [0; 32],
        },
    };

    /// What the Bonsai key signs for this payment. It authorizes every input, since all of them are
    /// the account's own notes, which [`build`] checked.
    pub fn payment_message(&self) -> [u8; PAYMENT_MESSAGE_SIZE] {
        let mut message = [0; PAYMENT_MESSAGE_SIZE];
        message[..32].copy_from_slice(&self.approving.sighash);
        message[34..].copy_from_slice(&self.inputs.to_le_bytes());
        message
    }
}

/// The JoinSplits' parts of the transaction id: the compact parts, the memos, the rest, and the
/// hashes of the outputs' payloads.
struct EffectHashers {
    compact: Blake2b_256,
    memos: Blake2b_256,
    rest: Blake2b_256,
    payloads: Blake2b_256,
}

/// What a pool's note reveals when it is spent, from `nk`, whose it is, its value, `rho` and `rseed`.
type NullifierOf = fn(
    &[u8; 32],
    &ValidatedRecipient,
    u64,
    &[u8; 32],
    &[u8; 32],
) -> Result<[u8; 32], ledger_zcash_crypto::Error>;

/// The nullifiers of the notes that a transaction spends from one pool.
type Nullifiers = ArrayVec<[u8; 32], { MAX_PROOFS * MAX_INPUTS }>;

/// Builds the transaction of `kind` that `notes` describes, as `docs/APDU.md` lays it out, into the
/// empty `review`. What an error leaves there must not be used.
///
/// Refuses one that spends a note twice or one that isn't the account's, that has no output of any
/// value or over [`MAX_REVIEWED_OUTPUTS`] of them, or whose fee, which is what it takes from the pools,
/// is over [`MAX_FEE`]. A key switch spends notes of the old addresses and may not pay those. One that
/// has Orchard notes pays nobody. A payment spends only notes of the addresses that commit to the
/// account's Bonsai key. Calls `stay_responsive` before each note.
///
/// The hashes of the outputs' opaque payloads go into the SigHash as they are. The payloads don't
/// come from the notes, and can't change who is paid or how much.
#[inline(never)]
pub fn build(
    keys: &Keys,
    kind: Kind,
    notes: &[u8],
    review: &mut Review,
    stay_responsive: &mut dyn FnMut(),
) -> Result<(), AppSW> {
    let mut notes = Reader(notes);
    let expiry_height = notes.array()?;
    let joinsplits = notes.byte()?.into();
    if !(1..=MAX_PROOFS).contains(&joinsplits) {
        return Err(refused("no JoinSplit, or too many"));
    }

    let new = keys.new_scopes()?;
    let old = match kind {
        Kind::KeySwitch => Some(keys.old_scopes()?),
        Kind::Payment => None,
    };
    let spent = old.as_ref().unwrap_or(&new);
    review.expiry_height = u32::from_le_bytes(*expiry_height);
    review.public_key = keys.public_key;
    let mut nullifiers = Nullifiers::new();
    let mut hashers = EffectHashers {
        compact: hasher(b"ZTxIdIrnJSplCHsh")?,
        memos: hasher(b"ZTxIdIrnJSplMHsh")?,
        rest: hasher(b"ZTxIdIrnJSplNHsh")?,
        payloads: hasher(b"ZTxIdIrnPaylList")?,
    };
    let mut released = 0;
    for _ in 0..joinsplits {
        released += build_joinsplit(
            keys,
            kind,
            [spent, &new],
            &mut notes,
            &mut hashers,
            &mut nullifiers,
            review,
            stay_responsive,
        )?;
    }
    review.approving.nullifier = *nullifiers.first().ok_or(AppSW::TechnicalProblem)?;
    review.inputs = nullifiers.len() as u16;
    let commitment = match kind {
        Kind::KeySwitch => Some(keys.commitment(&review.approving.nullifier)?),
        Kind::Payment => None,
    };
    let joinsplits_hash = hash(
        b"ZTxIdIrnJSpl_Hsh",
        &[
            &finish(hashers.compact)?,
            &finish(hashers.memos)?,
            &finish(hashers.rest)?,
            &[kind.tag()],
            commitment.as_ref().map_or(&[], |commitment| commitment),
            &finish(hashers.payloads)?,
        ],
    )?;

    let mut bundles = hasher(b"ZTxIdEffBnd_Hash")?;
    let mut orchard_released = 0;
    if kind == Kind::KeySwitch {
        let proofs = notes.byte()?.into();
        if joinsplits + proofs > MAX_PROOFS {
            return Err(refused("too many proofs"));
        }
        if proofs > 0 {
            // One transaction with both would show that one account had them.
            if review.ironwood.notes > 0 {
                return Err(refused("Ironwood and Orchard notes together"));
            }
            // Moving them shows their total, which would then be tied to the payment.
            let is_change = |output: &ReviewedOutput| output.scope == Some(Scope::Internal);
            if !review.outputs.iter().all(is_change) {
                return Err(refused("a payment with Orchard notes"));
            }
            // The pools' nullifiers are apart.
            nullifiers.clear();
            let orchard_hash;
            (orchard_released, orchard_hash) = spend_orchard(
                keys,
                spent,
                proofs,
                &mut notes,
                &mut nullifiers,
                &mut review.orchard,
                stay_responsive,
            )?;
            update(&mut bundles, ORCHARD_BUNDLE)?;
            update(&mut bundles, &orchard_hash)?;
        }
    }
    notes.finish()?;
    update(&mut bundles, JOINSPLIT_BUNDLE)?;
    update(&mut bundles, &joinsplits_hash)?;

    let taken = orchard_released + released;
    review.fee = u64::try_from(taken)
        .ok()
        .filter(|fee| *fee <= MAX_FEE)
        .ok_or_else(|| refused("less than no fee, or too large a fee"))?;
    if review.outputs.is_empty() {
        return Err(refused("no output to review"));
    }

    let mut deltas = hasher(b"ZTxIdVPDeltaHash")?;
    for (bundle, delta) in [
        (ORCHARD_BUNDLE, orchard_released),
        (JOINSPLIT_BUNDLE, released),
        (FEE_BUNDLE, -taken),
    ] {
        // Deltas of zero are left out.
        if delta != 0 {
            update(&mut deltas, bundle)?;
            update(&mut deltas, &delta.to_le_bytes())?;
        }
    }
    let header_hash = hash(
        b"ZTxIdHeadersH_v7",
        &[
            TX_HEADER.map(u32::to_le_bytes).as_flattened(),
            expiry_height,
        ],
    )?;
    review.approving.sighash = sighash(&header_hash, &finish(deltas)?, &finish(bundles)?)?;
    Ok(())
}

/// Builds the JoinSplit that the next of `notes` describes, and adds what it hashes to, its
/// nullifiers and what the user sees of it. Returns the value it releases.
#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "each is what one JoinSplit reads or adds to"
)]
fn build_joinsplit(
    keys: &Keys,
    kind: Kind,
    [spent, new]: [&[ScopeKeys; 2]; 2],
    notes: &mut Reader<'_>,
    hashers: &mut EffectHashers,
    nullifiers: &mut Nullifiers,
    review: &mut Review,
    stay_responsive: &mut dyn FnMut(),
) -> Result<i64, AppSW> {
    let size: &[u8; 2] = notes.array()?;
    if !kind.sizes().contains(size) {
        return Err(refused("not a size that its JoinSplits have"));
    }
    let first = nullifiers.len();
    let mut balance = 0;
    for _ in 0..size[0] {
        stay_responsive();
        balance += spend(
            keys,
            spent,
            spend_nullifier_v3_for_recipient,
            notes,
            nullifiers,
            &mut review.ironwood,
        )?;
    }
    let nullifiers = &nullifiers[first..];
    update(&mut hashers.compact, nullifiers.as_flattened())?;

    // The balance is hashed before the outputs that it takes in.
    let mut outputs = ArrayVec::<_, MAX_OUTPUTS>::new();
    for _ in 0..size[1] {
        let output = Output::read(notes)?;
        balance -= output.value.cast_signed();
        outputs.push(output);
    }
    update(&mut hashers.rest, size)?;
    update(&mut hashers.rest, &balance.to_le_bytes())?;
    // Output i's rho is the nullifier of input i.
    for (output, rho) in outputs.iter().zip(nullifiers) {
        stay_responsive();
        // A key switch that left a note where it was would only look like one.
        if kind == Kind::KeySwitch && recipient(spent, output.address)?.is_some() {
            return Err(refused("an output to an old address of the account"));
        }
        if let Some(reviewed) = make(new, output, rho, hashers, &mut review.memo_bytes)? {
            review
                .outputs
                .try_push(reviewed)
                .map_err(|_| refused("too many outputs to review"))?;
        }
    }
    Ok(balance)
}

/// A note to make, as a request has it.
struct Output<'a> {
    address: &'a [u8; ORCHARD_RAW_ADDRESS_SIZE],
    value: u64,
    rseed: &'a [u8; 32],
    payload_hash: &'a [u8; 32],
    /// The extension block of a PCZT's output, which may only have the user address receivers.
    extensions: &'a [u8],
    /// The memo without the zeros that fill it up, or nothing for ZIP 302's empty one.
    memo: &'a [u8],
}

impl<'a> Output<'a> {
    /// Reads the next of `notes`.
    fn read(notes: &mut Reader<'a>) -> Result<Self, AppSW> {
        Ok(Self {
            address: notes.array()?,
            value: notes.value()?,
            rseed: notes.array()?,
            payload_hash: notes.array()?,
            extensions: {
                let length = notes.byte()?;
                notes.take(length.into())?
            },
            memo: {
                let length = u16::from_le_bytes(*notes.array()?);
                notes.take(length.into())?
            },
        })
    }
}

/// Makes `output` with `rho`, adds what it hashes to, and returns what the user sees of it, or `None`
/// if it has no value and no memo. `new` are the keys of the account's addresses that commit to its
/// Bonsai key, and `memo_bytes` is [`Review::memo_bytes`].
#[inline(never)]
fn make(
    new: &[ScopeKeys; 2],
    output: &Output<'_>,
    rho: &[u8; 32],
    hashers: &mut EffectHashers,
    memo_bytes: &mut usize,
) -> Result<Option<ReviewedOutput>, AppSW> {
    let payee = recipient(new, output.address)?.map(|(_, keys)| keys);
    let scope = payee.map(|keys| keys.scope);
    // No wallet writes to itself, and the reviews have no place for it.
    if !output.memo.is_empty() && scope == Some(Scope::Internal) {
        return Err(refused("a memo on change"));
    }
    let mut memo = [0; ORCHARD_MEMO_SIZE];
    memo.get_mut(..output.memo.len())
        .ok_or_else(|| refused("too long a memo"))?
        .copy_from_slice(output.memo);
    if output.memo.is_empty() {
        memo[0] = ZCASH_MEMO_EMPTY_TAG;
    }
    let reviewed_memo = memo_display(memo_bytes, &memo).map_err(|_| AppSW::NotEnoughMemorySpace)?;
    let is_reviewed = output.value != 0 || reviewed_memo.is_some();
    let receivers = parse_user_address_extension(output.extensions)
        .map_err(|_| refused("invalid user address receivers"))?;
    if receivers.is_some() && (scope == Some(Scope::Internal) || !is_reviewed) {
        return Err(refused("a user address that the review would leave out"));
    }
    let mut made = JoinSplitOutput::EMPTY;
    joinsplit_output(
        &mut made,
        // The account's own external key is the one that recovers what it paid to others.
        &payee.unwrap_or(&new[0]).ovk,
        output.address,
        output.value,
        rho,
        output.rseed,
        &memo,
    )
    .map_err(|_| refused("an invalid output"))?;
    let (compact, rest) = made
        .enc_ciphertext
        .split_at(ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE);
    let (memo, rest) = rest.split_at(ORCHARD_MEMO_SIZE);
    for part in [&made.cmx[..], &made.ephemeral_key, compact] {
        update(&mut hashers.compact, part)?;
    }
    update(&mut hashers.memos, memo)?;
    update(&mut hashers.rest, rest)?;
    update(&mut hashers.rest, &made.out_ciphertext)?;
    update(&mut hashers.payloads, output.payload_hash)?;
    Ok(is_reviewed.then_some(ReviewedOutput {
        address: *output.address,
        value: output.value,
        scope,
        receivers,
        memo: reviewed_memo,
    }))
}

/// Spends the Orchard notes of a key switch, ten for each of its `proofs`. Returns the value they
/// release and the hash of what they put on chain.
#[inline(never)]
fn spend_orchard(
    keys: &Keys,
    owners: &[ScopeKeys; 2],
    proofs: usize,
    notes: &mut Reader<'_>,
    nullifiers: &mut Nullifiers,
    spent: &mut Spent,
    stay_responsive: &mut dyn FnMut(),
) -> Result<(i64, [u8; 32]), AppSW> {
    let mut effects = hasher(b"ZTxIdOrchRecHash")?;
    let mut released = 0;
    for _ in 0..proofs {
        let first = nullifiers.len();
        let mut balance = 0;
        for _ in 0..MAX_INPUTS {
            stay_responsive();
            balance += spend(
                keys,
                owners,
                |nk, owner, value, rho, rseed| match value {
                    0 => unused_orchard_input(rho, rseed),
                    _ => spend_nullifier_for_recipient(nk, owner, value, rho, rseed),
                },
                notes,
                nullifiers,
                spent,
            )?;
        }
        update(&mut effects, nullifiers[first..].as_flattened())?;
        update(&mut effects, &balance.to_le_bytes())?;
        released += balance;
    }
    Ok((released, finish(effects)?))
}

/// Spends the next of `notes`, which has to be at an address of `owners`: adds its nullifier, which
/// must be a new one, and what the user sees of it. Returns its value.
#[inline(never)]
fn spend(
    keys: &Keys,
    owners: &[ScopeKeys; 2],
    nullifier: NullifierOf,
    notes: &mut Reader<'_>,
    nullifiers: &mut Nullifiers,
    spent: &mut Spent,
) -> Result<i64, AppSW> {
    let (owner, _) = recipient(owners, notes.array()?)?
        .ok_or_else(|| refused("an input isn't the account's"))?;
    let value = notes.value()?;
    let nullifier = nullifier(
        &keys.viewing_key[1],
        &owner,
        value,
        notes.array()?,
        notes.array()?,
    )
    .map_err(|_| refused("an invalid input"))?;
    if nullifiers.contains(&nullifier) {
        return Err(refused("a note is spent twice"));
    }
    nullifiers
        .try_push(nullifier)
        .map_err(|_| refused("too many notes"))?;
    if value != 0 {
        spent.notes += 1;
        spent.value += value;
    }
    Ok(value.cast_signed())
}

/// Which of `scopes` `address` belongs to, with its checked parts, or `None` when it is of neither.
/// Tries both either way.
#[inline(never)]
fn recipient<'a>(
    scopes: &'a [ScopeKeys; 2],
    address: &[u8; ORCHARD_RAW_ADDRESS_SIZE],
) -> Result<Option<(ValidatedRecipient, &'a ScopeKeys)>, AppSW> {
    let (diversifier, pk_d) = address
        .split_first_chunk::<11>()
        .ok_or(AppSW::TechnicalProblem)?;
    let pk_d = pk_d.try_into().map_err(|_| AppSW::TechnicalProblem)?;
    let base = DiversifiedBase::derive(diversifier).map_err(map_ledger_crypto_error)?;
    let mut found = None;
    for keys in scopes {
        let recipient = ValidatedRecipient::from_ivk(&keys.ivk, &base, pk_d)
            .map_err(map_ledger_crypto_error)?;
        found = found.or(recipient.map(|recipient| (recipient, keys)));
    }
    Ok(found)
}

/// The signature hash (ZIP 248's variant 0 for the JoinSplit bundle), from the hashes of the
/// transaction's parts.
#[inline(never)]
fn sighash(header: &[u8; 32], deltas: &[u8; 32], bundles: &[u8; 32]) -> Result<[u8; 32], AppSW> {
    let mut personalization = *b"ZcashTxHash_\0\0\0\0";
    personalization[12..].copy_from_slice(&BRANCH_ID.to_le_bytes());
    let txid = hash(&personalization, &[header, deltas, bundles])?;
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

/// What is left of a transaction that was built. For a key switch, it is what the second app proves:
/// `key_switch_t` in that app's `call.h`. It derives the spending key itself, so nothing here is
/// secret.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Transaction {
    /// The transaction's first, which a key switch's commitment binds. Worked out here from the note.
    pub nullifier: [u8; 32],
    pub sighash: [u8; 32],
}

impl Transaction {
    /// Vouches for this key switch to the second app, which can't tell what the SigHash is of or
    /// which app calls it. Only for one that the user approved.
    #[inline(never)]
    pub fn vouch(self) -> Result<VouchedKeySwitch, AppSW> {
        let sk = spending_key()?;
        let key = sk
            .as_ref()
            .try_into()
            .map_err(|_| AppSW::TechnicalProblem)?;
        let expanded = prf_expand(key, CALL_TAG_DOMAIN, &[&self.nullifier, &self.sighash])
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
    key_switch: Transaction,
    tag: [u8; CALL_TAG_SIZE],
    /// The second app sets this to 1 once it has made the proof.
    result: u32,
}

/// The second app's name, which is how the operating system finds it.
const PROOF_APP: [u8; 13] = *b"Zcash Prover\0";
/// What Ledger's own apps give as a library call's identifier.
const CALL_ID: u32 = 0x100;
/// The command that only returns.
const CALL_CHECK_PRESENCE: u32 = 0x4b53_0000;
/// The command that proves a key switch, with a [`VouchedKeySwitch`].
const CALL_PROVE_KEY_SWITCH: u32 = 0x4b53_0004;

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

pub mod vote;
