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
}

/// A key setup in progress.
struct Setup {
    account: u32,
    index: u32,
    setup: KeySetup,
}

/// A signature in progress, and the piece being sent.
struct Signing {
    key: Key,
    stream: Stream,
    piece: [u8; MAX_PIECE_BYTES],
    piece_len: usize,
    sent: usize,
}

impl Drop for Signing {
    /// Wipes the piece buffer, which may hold the unsent rest of a one-time signature.
    fn drop(&mut self) {
        self.piece.zeroize();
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

    /// Starts signing `message` under `context` with key `index` of `account`, whose public key the
    /// caller has authenticated. Returns the top-tree leaf whose path the host must send.
    pub fn begin_signing(
        &mut self,
        account: u32,
        index: u32,
        public_key: &[u8; 2 * N],
        context: &[u8],
        message: &[u8],
    ) -> Result<u16, AppSW> {
        self.0 = State::Idle;
        let key = derive::signing_key(account, index, public_key)?;
        let stream = key.start(context, message).ok_or(AppSW::TechnicalProblem)?;
        let leaf = stream.top_index();
        self.0 = State::Signing(on_heap(Signing {
            key,
            stream,
            piece: [0; MAX_PIECE_BYTES],
            piece_len: 0,
            sent: 0,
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

    /// Whether a signature is in progress.
    pub fn is_signing(&self) -> bool {
        matches!(self.0, State::Signing(_))
    }

    /// Writes the next part of the signature and returns its length, 0 once it is all out. The
    /// empty part also drops the key.
    pub fn next_chunk(&mut self, out: &mut [u8; SIGNATURE_CHUNK_BYTES]) -> Result<usize, AppSW> {
        let State::Signing(s) = &mut self.0 else {
            return Err(AppSW::BadState);
        };
        let s = &mut s[0];
        if s.sent == s.piece_len {
            s.piece_len = s
                .stream
                .next_piece(&s.key, &mut s.piece)
                .ok_or(AppSW::BadState)?;
            s.sent = 0;
        }
        let len = (s.piece_len - s.sent).min(SIGNATURE_CHUNK_BYTES);
        out[..len].copy_from_slice(&s.piece[s.sent..s.sent + len]);
        s.sent += len;
        // The host has read the whole piece, so the buffer need not keep it.
        if s.sent == s.piece_len {
            s.piece.zeroize();
        }
        if len == 0 {
            self.0 = State::Idle;
        }
        Ok(len)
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
