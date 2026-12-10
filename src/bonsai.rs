//! Bonsai post-quantum keys: setting one up from the device seed and handing the wallet its public
//! data. Testnet builds only while the wallet's key derivation is provisional.
//!
//! Setting up a key computes its top tree's 512 leaves, about 11 s on a Nano S Plus. The device
//! sends them as it makes them and keeps only the root, so the wallet stores the leaves and later
//! supplies the path a signature needs. The reply ends with a tag (see [`derive::tag`]) that lets
//! the device accept the key's public key again without repeating the setup.
mod blake2;
mod derive;
mod scheme;

use crate::AppSW;
pub use derive::TAG_BYTES;
use scheme::{KeySetup, N, UPPER_SIBLINGS};

/// Public leaves per reply: twelve fit in a short APDU.
pub const LEAF_PAGE_BYTES: usize = 12 * N;
/// The public key, the derived siblings above the live subtree, then the tag.
pub const KEY_REPLY_BYTES: usize = 2 * N + UPPER_SIBLINGS * N + TAG_BYTES;

enum State {
    Idle,
    Setup {
        account: u32,
        index: u32,
        setup: KeySetup,
    },
    /// Holds only public data: the key's secrets are dropped once its root is known.
    Done([u8; KEY_REPLY_BYTES]),
}

/// The one key setup the app runs at a time. Starting another drops it.
pub struct Provisioning(State);

impl Provisioning {
    pub const fn new() -> Self {
        Self(State::Idle)
    }

    /// Starts setting up the regular Bonsai key `index` of `account`.
    pub fn begin(&mut self, account: u32, index: u32) -> Result<(), AppSW> {
        self.0 = State::Idle;
        let setup = derive::key_setup(account, index)?;
        self.0 = State::Setup {
            account,
            index,
            setup,
        };
        Ok(())
    }

    /// Writes the next page of top-tree leaves and returns its length. The page holding the last
    /// leaf completes the key.
    pub fn next_leaves(&mut self, out: &mut [u8; LEAF_PAGE_BYTES]) -> Result<usize, AppSW> {
        let State::Setup { setup, .. } = &mut self.0 else {
            return Err(AppSW::BadState);
        };
        let len = setup.next_leaves(out);
        if setup.is_complete() {
            self.finish()?;
        }
        Ok(len)
    }

    /// Replaces the completed setup with the key's public reply.
    fn finish(&mut self) -> Result<(), AppSW> {
        let State::Setup {
            account,
            index,
            setup,
        } = &self.0
        else {
            return Err(AppSW::BadState);
        };
        let (account, index) = (*account, *index);
        let key = setup.key().ok_or(AppSW::BadState)?;
        let public_key = key.public_key();
        let mut reply = [0; KEY_REPLY_BYTES];
        reply[..2 * N].copy_from_slice(&public_key);
        reply[2 * N..2 * N + UPPER_SIBLINGS * N].copy_from_slice(&key.upper_siblings());
        // Assigning drops the setup where it lies, so `Key`'s `Drop` wipes the secrets in this
        // slot. Moving the setup out first would wipe only the moved copy.
        self.0 = State::Idle;
        reply[2 * N + UPPER_SIBLINGS * N..].copy_from_slice(&derive::tag(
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

    /// Drops any setup in progress, after a failed command.
    pub fn reset(&mut self) {
        self.0 = State::Idle;
    }
}
