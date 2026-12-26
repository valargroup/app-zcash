//! The key switch: moving an account's notes to addresses that commit to a Bonsai (post-quantum)
//! key, which comes from the seed as the spending key does.
//!
//! The wallet sends the unsigned transaction and the notes of its JoinSplits, in the encoding of
//! Vizor's key switch demo (`HWKS`, version 8). This checks that the transaction is the one those
//! notes make for this account, that all of it goes to addresses of this device's own Bonsai key,
//! and that it carries this device's key commitment. Once the user approves it, [`prove`] has a
//! second app make the proof, which takes most of the RAM.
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
use ledger_zcash_crypto::bonsai::{BONSAI_PUBLIC_KEY_SIZE, bonsai_public_key, bonsai_rivk};
use ledger_zcash_crypto::orchard::{
    JoinSplitOutput, ORCHARD_ENC_CIPHERTEXT_SIZE, ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE,
    ORCHARD_NOTE_PLAINTEXT_SIZE, ORCHARD_OUT_CIPHERTEXT_SIZE, ORCHARD_RAW_ADDRESS_SIZE,
    ValidatedRecipient, is_joinsplit_output, spend_nullifier_v3_for_recipient,
};
use ledger_zcash_crypto::{
    DiversifiedBase, orchard_dk_ovk, orchard_ivk, orchard_rivk_internal, prf_expand,
};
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

/// The most bytes a request may have, which is what one of [`MAX_JOINSPLITS`] takes.
pub const MAX_REQUEST_SIZE: usize = 6477;
/// The notes that a key switch's JoinSplit spends and makes.
const INPUTS: usize = 10;
const OUTPUTS: usize = 2;
/// The most JoinSplits a key switch may have.
const MAX_JOINSPLITS: usize = 2;

/// What every request starts with.
const MAGIC: &[u8] = b"HWKS\x08";
const PREPARE_REQUEST: u8 = 1;
const KEY_SWITCH_REQUEST: u8 = 3;
/// Bytes of the answer to [`Request::Prepare`]: the trapdoor secret and the Bonsai public key.
pub const PREPARE_RESPONSE_SIZE: usize = 32 + BONSAI_PUBLIC_KEY_SIZE;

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
const TRAPDOOR_SECRET_DOMAIN: u8 = 0xfd;
const BONSAI_SECRET_DOMAIN: u8 = 0xf0;
const BONSAI_SEED_DOMAIN: u8 = 0xf1;
/// The domain of the tag on a call to the second app, over the key switch to prove.
const CALL_TAG_DOMAIN: u8 = 0xf2;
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

/// What the device answers a request with.
pub enum Request<'a> {
    /// Share what a wallet needs to build a key switch beside the account's viewing key, which it
    /// gets from `INS_GET_VK`.
    Prepare,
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
            PREPARE_REQUEST => {
                reader.finish()?;
                Ok(Self::Prepare)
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
    /// Derives the keys of account 0. The Bonsai public key takes a while to work out, so a caller
    /// that has it from before passes it in `public_key`. Otherwise it is left there, and
    /// `stay_responsive` is called as it is built.
    #[inline(never)]
    pub fn derive(
        public_key: &mut Option<[u8; BONSAI_PUBLIC_KEY_SIZE]>,
        stay_responsive: &mut dyn FnMut(),
    ) -> Result<Self, AppSW> {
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

        let public_key = match public_key {
            Some(public_key) => *public_key,
            None => *public_key.insert(derive_public_key(key, stay_responsive)?),
        };
        Ok(Self {
            viewing_key,
            trapdoor_secret: expand(key, TRAPDOOR_SECRET_DOMAIN, &[])?,
            public_key,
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

    /// Whether `commitment` is this device's for the key switch whose first nullifier is `first`.
    #[inline(never)]
    fn is_commitment(&self, first: &[u8; 32], commitment: &[u8; 64]) -> Result<bool, AppSW> {
        let mut extra = [0; KEY_COMMITMENT_EXTRA_SIZE];
        extra[..first.len()].copy_from_slice(first);
        let trapdoor: Zeroizing<[u8; 32]> =
            expand(&self.trapdoor_secret, TRAPDOOR_DOMAIN, &[&extra])?;
        let own = prf_expand(
            &trapdoor,
            KEY_COMMITMENT_DOMAIN,
            &[self.viewing_key.as_flattened(), &extra],
        )
        .map_err(map_ledger_crypto_error)?;
        Ok(secure_memcmp(&*own, commitment))
    }

    /// The keys of both scopes of the addresses whose notes a key switch spends.
    fn old_scopes(&self) -> Result<[ScopeKeys; 2], AppSW> {
        self.scopes(&self.viewing_key[2])
    }

    /// The keys of both scopes of the addresses that commit to the device's Bonsai key.
    fn new_scopes(&self) -> Result<[ScopeKeys; 2], AppSW> {
        let [ak, nk, _] = &*self.viewing_key;
        self.scopes(&*bonsai_rivk(&self.public_key, ak, nk).map_err(map_ledger_crypto_error)?)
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
#[inline(never)]
fn derive_public_key(
    sk: &[u8; 32],
    stay_responsive: &mut dyn FnMut(),
) -> Result<[u8; BONSAI_PUBLIC_KEY_SIZE], AppSW> {
    let bonsai_secret = expand(sk, BONSAI_SECRET_DOMAIN, &[])?;
    let seed = expand(sk, BONSAI_SEED_DOMAIN, &[])?;
    bonsai_public_key(&bonsai_secret, &seed, |leaf| {
        if leaf.is_multiple_of(16) {
            stay_responsive();
        }
    })
    .map_err(map_ledger_crypto_error)
}

/// An output with value. It pays an address of the account that commits to its Bonsai key.
pub struct ReviewedOutput {
    pub address: [u8; ORCHARD_RAW_ADDRESS_SIZE],
    pub value: u64,
    /// Which of the account's scopes the address is of. The internal one is for change.
    pub scope: Scope,
}

/// A key switch that was checked, as the user reviews it. Notes of no value only fill the places
/// that a JoinSplit's size leaves over, so they are not here.
pub struct Review {
    pub inputs: ArrayVec<u64, { MAX_JOINSPLITS * INPUTS }>,
    pub outputs: ArrayVec<ReviewedOutput, { MAX_JOINSPLITS * OUTPUTS }>,
    pub fee: u64,
    pub expiry_height: u32,
    pub public_key: [u8; BONSAI_PUBLIC_KEY_SIZE],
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
/// Refuses anything but the one encoding of a transaction whose JoinSplits are the ones `notes`
/// make, spend only the account's notes, each once, pay only the account's addresses that commit to
/// its Bonsai key, and release exactly the fee, of [`MAX_FEE`] at most, and whose key commitment is
/// the one this device makes for the first nullifier. Calls `stay_responsive` before each note.
///
/// The hashes of the outputs' opaque payloads go into the SigHash as they are. The payloads don't
/// come from the notes, and can't change who is paid or how much.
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
    if !(1..=MAX_JOINSPLITS).contains(&count.into()) {
        return Err(refused("no JoinSplit, or too many"));
    }
    effecting.expect(&[count])?;

    let scopes = [keys.old_scopes()?, keys.new_scopes()?];
    let mut review = Review {
        inputs: ArrayVec::new(),
        outputs: ArrayVec::new(),
        fee,
        expiry_height,
        public_key: keys.public_key,
        to_prove: KeySwitch {
            nullifier: [0; 32],
            sighash: [0; 32],
        },
    };
    let mut nullifiers = ArrayVec::new();
    let mut released = 0i128;
    for _ in 0..count {
        released += check_joinsplit(
            keys,
            &scopes,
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

    let commitment = effecting.array::<65>()?;
    let [KEY_SWITCH_FLAGS, commitment @ ..] = commitment else {
        return Err(refused("not a key switch"));
    };
    if !keys.is_commitment(&review.to_prove.nullifier, commitment)? {
        return Err(refused(
            "not this device's key commitment for this key switch",
        ));
    }
    let payload_hashes = effecting.take(usize::from(count) * OUTPUTS * 32)?;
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
            &[KEY_SWITCH_FLAGS],
            commitment,
            &hash(b"ZTxIdIrnPaylList", &[payload_hashes])?,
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
    [old, new]: &[[ScopeKeys; 2]; 2],
    effecting: &mut Reader<'a>,
    notes: &mut Reader<'_>,
    hashers: &mut EffectHashers,
    nullifiers: &mut ArrayVec<&'a [u8; 32], { MAX_JOINSPLITS * INPUTS }>,
    review: &mut Review,
    stay_responsive: &mut dyn FnMut(),
) -> Result<i128, AppSW> {
    const SIZE: &[u8] = &[INPUTS as u8, OUTPUTS as u8];
    notes.expect(SIZE)?;
    effecting.expect(SIZE)?;
    let first = nullifiers.len();
    let mut balance = 0i128;

    for _ in 0..INPUTS {
        stay_responsive();
        let nullifier = effecting.array()?;
        let (own, value) = check_input(keys, old, notes)?;
        if own != *nullifier {
            return Err(refused("a nullifier isn't its note's"));
        }
        if nullifiers.is_empty() {
            review.to_prove.nullifier = own;
        }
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
    update(&mut hashers.rest, SIZE)?;
    update(&mut hashers.rest, value_balance)?;

    for i in 0..OUTPUTS {
        stay_responsive();
        let output = JoinSplitOutput {
            cmx: effecting.array()?,
            ephemeral_key: effecting.array()?,
            enc_ciphertext: effecting.take(ORCHARD_ENC_CIPHERTEXT_SIZE)?,
            out_ciphertext: effecting.take(ORCHARD_OUT_CIPHERTEXT_SIZE)?,
        };
        let address = notes.array()?;
        let value = u64::from_le_bytes(*notes.array()?);
        let (_, payee) = recipient(new, address)?
            .ok_or_else(|| refused("an output isn't to the account's Bonsai key"))?;
        // Output i's rho is the nullifier of input i.
        if !is_joinsplit_output(
            &output,
            &payee.ovk,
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
        update(&mut hashers.rest, output.out_ciphertext)?;
        if value != 0 {
            review.outputs.push(ReviewedOutput {
                address: *address,
                value,
                scope: payee.scope,
            });
        }
        balance -= i128::from(value);
    }
    if balance != i128::from(i64::from_le_bytes(*value_balance)) {
        return Err(refused("a value balance isn't its notes'"));
    }
    Ok(balance)
}

/// Checks that the next of `notes` is one of the account's, and returns its nullifier and value.
#[inline(never)]
fn check_input(
    keys: &Keys,
    old: &[ScopeKeys; 2],
    notes: &mut Reader<'_>,
) -> Result<([u8; 32], u64), AppSW> {
    let (owner, _) =
        recipient(old, notes.array()?)?.ok_or_else(|| refused("an input isn't the account's"))?;
    let value = u64::from_le_bytes(*notes.array()?);
    let (rho, rseed) = (notes.array()?, notes.array()?);
    let nullifier =
        spend_nullifier_v3_for_recipient(&keys.viewing_key[1], &owner, value, rho, rseed)
            .map_err(|_| refused("an invalid input"))?;
    Ok((nullifier, value))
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
    /// The transaction's first, which its key commitment binds. Worked out here from the note.
    pub nullifier: [u8; 32],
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
