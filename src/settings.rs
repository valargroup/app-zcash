use ledger_device_sdk::nvm::*;
use ledger_zcash_crypto::bonsai::BONSAI_SAVED_KEY_SIZE;
use zeroize::Zeroizing;

// Backing store for the NBGL home screen's settings pane. The app exposes no toggles, but
// `NbglHomeAndSettings::nvm_settings()` still requires a storage handle, so this slot is what
// `Settings::get_mut` hands it — not a spare slot awaiting a use.
const SETTINGS_SIZE: usize = 10;

/// First byte of [`TRUSTED_INPUT_KEY`] once a key is stored. Any other value, including the
/// bytes of a slot never written, reads as no key.
const TRUSTED_KEY_SET: u8 = 1;

/// Size of [`TRUSTED_INPUT_KEY`]: the marker byte, then the key.
const TRUSTED_KEY_STORAGE_SIZE: usize = 1 + 32;

/// Bytes of the tag on a saved Bonsai public key.
pub const BONSAI_KEY_TAG_SIZE: usize = 32;

/// A Bonsai public key as it is saved, then its tag.
pub type SavedBonsaiKey = [u8; BONSAI_SAVED_KEY_SIZE + BONSAI_KEY_TAG_SIZE];

ledger_device_sdk::nvm_data! {
    static mut DATA: AtomicStorage<[u8; SETTINGS_SIZE]> =
        AtomicStorage::new(&[0u8; SETTINGS_SIZE]);

    // Stored as bytes, decoded and checked on read: NVM storages hold types every bit pattern
    // of which is a valid value, which a `bool` flag is not.
    static mut TRUSTED_INPUT_KEY: AtomicStorage<[u8; TRUSTED_KEY_STORAGE_SIZE]> =
        AtomicStorage::new(&[0u8; TRUSTED_KEY_STORAGE_SIZE]);

    // Not atomic: the tag tells a write that was cut short, as it does a slot never written.
    static mut BONSAI_KEY: AlignedStorage<SavedBonsaiKey> =
        AlignedStorage::new([0u8; size_of::<SavedBonsaiKey>()]);
}

pub type TrustedInputKey = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy)]
pub struct Settings;

impl Default for Settings {
    fn default() -> Self {
        Settings
    }
}

impl Settings {
    /// The settings storage, for `nvm_settings`.
    ///
    /// # Safety
    /// No other reference to the storage may be in use while the returned one is: call it once
    /// per home screen, and do not read the storage through another reference while that screen
    /// is shown.
    #[inline(never)]
    pub unsafe fn get_mut(&mut self) -> &'static mut AtomicStorage<[u8; SETTINGS_SIZE]> {
        let data = &raw mut DATA;
        unsafe { (*data).get_mut() }
    }

    pub fn trusted_input_key(&mut self) -> Option<TrustedInputKey> {
        let data = &raw const TRUSTED_INPUT_KEY;
        let storage = unsafe { (*data).get_ref() };
        let s = storage.get_ref();

        if s[0] != TRUSTED_KEY_SET {
            return None;
        }

        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&s[1..]);
        Some(key)
    }

    pub fn set_trusted_input_key(&mut self, trusted_input_key: &TrustedInputKey) {
        let data = &raw mut TRUSTED_INPUT_KEY;
        let storage = unsafe { (*data).get_mut() };
        let mut stored = Zeroizing::new([0u8; TRUSTED_KEY_STORAGE_SIZE]);
        stored[0] = TRUSTED_KEY_SET;
        stored[1..].copy_from_slice(&**trusted_input_key);

        storage.update(&stored);
    }

    /// The slot for the Bonsai public key. Only its tag says whose key it has, if any.
    pub fn bonsai_key(&self) -> SavedBonsaiKey {
        let data = &raw const BONSAI_KEY;
        // SAFETY: the app is single-threaded, and no reference to the slot outlives this call or
        // the one that writes it.
        let storage = unsafe { (*data).get_ref() };
        *storage.get_ref()
    }

    /// Writes the slot that [`Self::bonsai_key`] reads.
    pub fn set_bonsai_key(&mut self, saved: &SavedBonsaiKey) {
        let data = &raw mut BONSAI_KEY;
        // SAFETY: as in `bonsai_key`.
        let storage = unsafe { (*data).get_mut() };
        storage.update(saved);
    }
}
