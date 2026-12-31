//! Bonsai post-quantum keys: setting one up from the device seed, handing the wallet its public
//! data, and signing with it. The derivation follows the wallet's (see `derive`).
//!
//! Setting up a key computes its top tree's 512 leaves, about 11 s on a Nano S Plus. The device
//! sends them as it makes them and keeps only the root, so the wallet stores the leaves and later
//! supplies the path a signature needs. The reply ends with a tag (see [`derive::tag_of`]) that lets
//! the device accept the key's public key again without repeating the setup.
mod blake2;
mod derive;
mod scheme;

use crate::AppSW;
use alloc::boxed::Box;
use alloc::vec::Vec;
pub use derive::{TAG_BYTES, check_tag};
pub use scheme::N;
use scheme::{Key, KeySetup, MAX_PIECE_BYTES, Stream, UPPER_SIBLINGS};
use zeroize::Zeroize;
use zpq_blake2_160::SIGNATURE_BYTES;

/// Common's context for every PQ spend. The digest commits to the coin format and scheme.
const SIGNING_CONTEXT: &[u8] = b"ZcashT";

/// Public leaves per reply: twelve fit in a short APDU.
pub const LEAF_PAGE_BYTES: usize = 12 * N;
/// The public key, the derived siblings above the live subtree, then the tag.
pub const KEY_REPLY_BYTES: usize = 2 * N + UPPER_SIBLINGS * N + TAG_BYTES;
/// Signature bytes per reply.
pub const SIGNATURE_CHUNK_BYTES: usize = 255;

/// The setup and signing states are on the heap. Kept in the app's static context, their bytes
/// would come out of the stack, which Orchard signing on Nano X needs nearly all of. `Done` stays
/// inline: it outlives the setup into the next transaction, whose parsing needs the heap.
#[allow(
    clippy::large_enum_variant,
    reason = "`Done` stays inline on purpose, see above"
)]
enum State {
    Idle,
    Setup(Box<[Setup; 1]>),
    /// Holds only public data: the key's secrets are dropped once its root is known.
    Done([u8; KEY_REPLY_BYTES]),
    Signing(Box<[Signing; 1]>),
    Verified(VerifiedSignature),
}

/// Created only by checking the completed buffer against the approved input.
struct VerifiedSignature;

/// A key setup in progress.
struct Setup {
    account: u32,
    index: u32,
    setup: KeySetup,
}

/// A signature in progress and the approved input it must verify against.
struct Signing {
    key: Key,
    stream: Stream,
    piece: [u8; MAX_PIECE_BYTES],
    public_key: [u8; 2 * N],
    digest: [u8; 32],
}

impl Drop for Signing {
    /// The scratch space can still hold an unverified one-time signature.
    fn drop(&mut self) {
        self.piece.zeroize();
    }
}

/// Only the PQ signing loop reserves this stack space. Keep unverified bytes private
/// and wipe them even if the host interrupts delivery with a new transaction.
pub struct SignatureBuffer {
    bytes: [u8; SIGNATURE_BYTES],
    sent: usize,
}

impl Drop for SignatureBuffer {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl SignatureBuffer {
    pub const fn new() -> Self {
        Self {
            bytes: [0; SIGNATURE_BYTES],
            sent: 0,
        }
    }

    fn prepare(&mut self, signing: &mut Signing) -> Result<VerifiedSignature, AppSW> {
        let mut remaining = self.bytes.as_mut_slice();
        loop {
            let len = signing
                .stream
                .next_piece(&signing.key, &mut signing.piece)
                .ok_or(AppSW::BadState)?;
            if len == 0 {
                break;
            }
            let (part, rest) = remaining
                .split_at_mut_checked(len)
                .ok_or(AppSW::TechnicalProblem)?;
            part.copy_from_slice(signing.piece.get(..len).ok_or(AppSW::TechnicalProblem)?);
            remaining = rest;
        }
        if !remaining.is_empty() {
            return Err(AppSW::TechnicalProblem);
        }
        self.verify(&signing.public_key, &signing.digest)
    }

    // The signing and verification scratch space must never overlap on the stack.
    #[inline(never)]
    fn verify(
        &self,
        public_key: &[u8; 2 * N],
        digest: &[u8; 32],
    ) -> Result<VerifiedSignature, AppSW> {
        if !zpq_blake2_160::verify(public_key, digest, SIGNING_CONTEXT, &self.bytes) {
            return Err(AppSW::TechnicalProblem);
        }
        Ok(VerifiedSignature)
    }
}

/// The one key setup or signature the app runs at a time. Starting either drops the other.
pub struct Provisioning(State);

impl Provisioning {
    pub const fn new() -> Self {
        Self(State::Idle)
    }

    /// Starts setting up the regular Bonsai key `index` of `account`.
    pub fn begin(&mut self, account: u32, index: u32) -> Result<(), AppSW> {
        self.0 = State::Idle;
        let setup = derive::key_setup(account, index)?;
        self.0 = State::Setup(on_heap(Setup {
            account,
            index,
            setup,
        })?);
        Ok(())
    }

    /// Writes the next page of top-tree leaves and returns its length. The page holding the last
    /// leaf completes the key.
    pub fn next_leaves(&mut self, out: &mut [u8; LEAF_PAGE_BYTES]) -> Result<usize, AppSW> {
        let State::Setup(setup) = &mut self.0 else {
            return Err(AppSW::BadState);
        };
        let setup = &mut setup[0].setup;
        let len = setup.next_leaves(out);
        if setup.is_complete() {
            self.finish()?;
        }
        Ok(len)
    }

    /// Replaces the completed setup with the key's public reply.
    fn finish(&mut self) -> Result<(), AppSW> {
        let State::Setup(boxed) = &self.0 else {
            return Err(AppSW::BadState);
        };
        let Setup {
            account,
            index,
            setup,
        } = &boxed[0];
        let (account, index) = (*account, *index);
        let key = setup.key().ok_or(AppSW::BadState)?;
        let public_key = key.public_key();
        let mut reply = [0; KEY_REPLY_BYTES];
        reply[..2 * N].copy_from_slice(&public_key);
        reply[2 * N..2 * N + UPPER_SIBLINGS * N].copy_from_slice(&key.upper_siblings());
        // Assigning drops the setup where it lies, so `Key`'s `Drop` wipes the secrets before the
        // heap frees them. Moving the setup out of its box first would wipe only the moved copy.
        self.0 = State::Idle;
        reply[2 * N + UPPER_SIBLINGS * N..].copy_from_slice(&derive::tag_of(
            account,
            index,
            &public_key,
        )?);
        self.0 = State::Done(reply);
        Ok(())
    }

    /// The finished key's public key, upper siblings and tag.
    pub fn key(&self) -> Result<&[u8; KEY_REPLY_BYTES], AppSW> {
        match &self.0 {
            State::Done(reply) => Ok(reply),
            _ => Err(AppSW::BadState),
        }
    }

    /// Starts signing the approved input digest with key `index` of `account`, whose public key the
    /// caller has authenticated. Returns the top-tree leaf whose path the host must send.
    pub fn begin_signing(
        &mut self,
        account: u32,
        index: u32,
        public_key: &[u8; 2 * N],
        digest: &[u8; 32],
    ) -> Result<u16, AppSW> {
        self.0 = State::Idle;
        let key = derive::signing_key(account, index, public_key)?;
        let stream = key
            .start(SIGNING_CONTEXT, digest)
            .ok_or(AppSW::TechnicalProblem)?;
        let leaf = stream.top_index();
        self.0 = State::Signing(on_heap(Signing {
            key,
            stream,
            piece: [0; MAX_PIECE_BYTES],
            public_key: *public_key,
            digest: *digest,
        })?);
        Ok(leaf)
    }

    /// Takes the next part of the signature's top path, `more` while parts remain. Refuses the
    /// path if it does not hash to the key's root.
    pub fn top_path(&mut self, chunk: &[u8], more: bool) -> Result<(), AppSW> {
        let State::Signing(signing) = &mut self.0 else {
            return Err(AppSW::BadState);
        };
        let signing = &mut signing[0];
        if signing.stream.accept_top_path(&signing.key, chunk, more) {
            Ok(())
        } else {
            Err(AppSW::IncorrectData)
        }
    }

    pub fn is_exporting_key(&self) -> bool {
        matches!(self.0, State::Setup(_) | State::Done(_))
    }

    /// Whether a signature is in progress.
    pub fn is_signing(&self) -> bool {
        matches!(self.0, State::Signing(_) | State::Verified(_))
    }

    /// The first read computes and verifies the entire signature. Drop the key
    /// before making even the first byte available to the transport.
    pub fn next_chunk<'a>(&mut self, buffer: &'a mut SignatureBuffer) -> Result<&'a [u8], AppSW> {
        if let State::Signing(signing) = &mut self.0 {
            let result = buffer.prepare(&mut signing[0]);
            self.finish_signing(result)?;
        }
        self.read_verified(buffer)
    }

    fn finish_signing(&mut self, result: Result<VerifiedSignature, AppSW>) -> Result<(), AppSW> {
        self.0 = State::Idle;
        self.0 = State::Verified(result?);
        Ok(())
    }

    fn read_verified<'a>(&mut self, buffer: &'a mut SignatureBuffer) -> Result<&'a [u8], AppSW> {
        if !matches!(self.0, State::Verified(_)) {
            return Err(AppSW::BadState);
        }
        let start = buffer.sent;
        buffer.sent = (start + SIGNATURE_CHUNK_BYTES).min(SIGNATURE_BYTES);
        if start == SIGNATURE_BYTES {
            self.0 = State::Idle;
        }
        Ok(&buffer.bytes[start..buffer.sent])
    }

    /// Drops any setup or signature in progress, after a failed command.
    pub fn reset(&mut self) {
        self.0 = State::Idle;
    }
}

/// Probe the same contiguous allocation as signing, then release it for the review screens.
pub fn signing_fits() -> bool {
    heap_slot::<Signing>().is_ok()
}

fn heap_slot<T>() -> Result<Vec<T>, AppSW> {
    let mut slot = Vec::new();
    slot.try_reserve_exact(1)
        .map_err(|_| AppSW::NotEnoughMemorySpace)?;
    Ok(slot)
}

/// Moves `value` to the heap, or refuses with `NotEnoughMemorySpace` when the heap cannot hold it,
/// instead of the allocator's panic.
fn on_heap<T>(value: T) -> Result<Box<[T; 1]>, AppSW> {
    let mut slot = heap_slot()?;
    slot.push(value);
    // At its exact capacity, the conversion keeps the allocation.
    slot.into_boxed_slice()
        .try_into()
        .map_err(|_| AppSW::TechnicalProblem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_device_sdk::testing::TestType;

    #[test_case]
    const INVALID_SIGNATURE_CANNOT_BE_READ: TestType = TestType {
        modname: module_path!(),
        name: "invalid_signature_cannot_be_read",
        f: || {
            let mut buffer = SignatureBuffer::new();
            buffer.bytes[0] = 42;
            let mut state = Provisioning(State::Verified(VerifiedSignature));
            match state.finish_signing(Err(AppSW::TechnicalProblem)) {
                Err(AppSW::TechnicalProblem) => (),
                _ => return Err(()),
            }
            match state.read_verified(&mut buffer) {
                Err(AppSW::BadState) => Ok(()),
                _ => Err(()),
            }
        },
    };
}
