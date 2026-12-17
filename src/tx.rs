use core::ptr::addr_of_mut;

use alloc::string::String;
use alloc::vec::Vec;
use ledger_device_sdk::hash::HashError;
use ledger_device_sdk::hash::blake2::Blake2b_256;
use ledger_device_sdk::hash::sha2::Sha2_256;
use ledger_device_sdk::libcall::swap::CreateTxParams;
use zcash_primitives::transaction::TxVersion;
use zcash_protocol::consensus::BranchId;

use ledger_device_sdk::log::error;

use crate::AppSW;
use crate::consts::UNHARDENED_MASK;
use crate::parser::orchard_decipher::{OrchardDecipherKeys, OwnAccountKeys};
use crate::parser::personalization::ZCASH_IRONWOOD_HASH_PERSONALIZATION;
use crate::parser::personalization::{
    ZCASH_OUTPUTS_HASH_PERSONALIZATION, ZCASH_PREVOUTS_HASH_PERSONALIZATION,
    ZCASH_SAPLING_HASH_PERSONALIZATION, ZCASH_SEQUENCE_HASH_PERSONALIZATION,
    ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION, ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION,
};
use crate::parser::{LegacyOutputParser, LegacyParser, LegacyParserMode, PcztParser};
use crate::utils::blake2b_256_pers::Blake2b256Personalization as _;
use crate::utils::{bip32_path::Bip32Path, derivation_account};
use orchard::bundle::commitments::ZCASH_ORCHARD_V5_HASH_PERSONALIZATION;

#[derive(Default)]
pub struct Hashers {
    // Transparent transaction hashers
    pub prevouts_hasher: Blake2b_256,
    pub sequence_hasher: Blake2b_256,
    pub outputs_hasher: Blake2b_256,
    pub amounts_hasher: Blake2b_256,
    pub scripts_hasher: Blake2b_256,

    pub orchard_hasher: Blake2b_256,
    pub sapling_hasher: Blake2b_256,

    pub tx_memo_hasher: Blake2b_256,
    pub tx_compact_hasher: Blake2b_256,
    pub tx_non_compact_hasher: Blake2b_256,

    // Legacy V4 txid is SHA256d over the V4-encoded transaction bytes.
    pub v4_tx_hasher: Sha2_256,

    pub ironwood_hasher: Blake2b_256,

    // ZIP 248 PQ effects digest of a v7 transaction, fed while its PQ outputs are parsed.
    pub pq_effects_hasher: Blake2b_256,
}

impl Hashers {
    // On Nano X a replacement header can arrive with the previous signature
    // still on the stack. Avoid a second, multi-KiB set of hashers there.
    fn reset(&mut self) {
        let Self {
            prevouts_hasher,
            sequence_hasher,
            outputs_hasher,
            amounts_hasher,
            scripts_hasher,
            orchard_hasher,
            sapling_hasher,
            tx_memo_hasher,
            tx_compact_hasher,
            tx_non_compact_hasher,
            v4_tx_hasher,
            ironwood_hasher,
            pq_effects_hasher,
        } = self;
        *prevouts_hasher = Default::default();
        *sequence_hasher = Default::default();
        *outputs_hasher = Default::default();
        *amounts_hasher = Default::default();
        *scripts_hasher = Default::default();
        *orchard_hasher = Default::default();
        *sapling_hasher = Default::default();
        *tx_memo_hasher = Default::default();
        *tx_compact_hasher = Default::default();
        *tx_non_compact_hasher = Default::default();
        *v4_tx_hasher = Default::default();
        *ironwood_hasher = Default::default();
        *pq_effects_hasher = Default::default();
    }

    pub fn init_v5_tx_hashers(&mut self) -> Result<(), HashError> {
        self.prevouts_hasher
            .init_with_perso(ZCASH_PREVOUTS_HASH_PERSONALIZATION)?;
        self.sequence_hasher
            .init_with_perso(ZCASH_SEQUENCE_HASH_PERSONALIZATION)?;
        self.outputs_hasher
            .init_with_perso(ZCASH_OUTPUTS_HASH_PERSONALIZATION)?;
        self.amounts_hasher
            .init_with_perso(ZCASH_TRANSPARENT_AMOUNTS_HASH_PERSONALIZATION)?;
        self.scripts_hasher
            .init_with_perso(ZCASH_TRANSPARENT_SCRIPTS_HASH_PERSONALIZATION)?;
        self.sapling_hasher
            .init_with_perso(ZCASH_SAPLING_HASH_PERSONALIZATION)?;
        self.orchard_hasher
            .init_with_perso(ZCASH_ORCHARD_V5_HASH_PERSONALIZATION)?;
        self.ironwood_hasher
            .init_with_perso(ZCASH_IRONWOOD_HASH_PERSONALIZATION)?;

        Ok(())
    }
}

#[derive(Default)]
pub struct TxOutputMemo {
    /// Names the kind of memo. Composed with the index of the output at display time, since that
    /// index is the only thing tying a memo to its recipient: an output without a memo contributes
    /// no field, so a label naming the kind alone leaves the position of a memo among the memo
    /// fields unable to identify which output it came with.
    pub label: &'static str,
    pub value: String,
}

impl TxOutputMemo {
    pub fn text(value: String) -> Self {
        Self {
            label: "memo",
            value,
        }
    }

    pub fn hash(value: String) -> Self {
        Self {
            label: "memo hash",
            value,
        }
    }
}

// Value pool an output belongs to. Used to classify the transfer type for the
// clear-signing review subtitle.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub enum TxPool {
    // Transparent (public) output.
    #[default]
    Transparent,
    // Shielded (private) output, Orchard or Ironwood: both show the same privacy line.
    Orchard,
}

/// How the address shown for an output relates to what the user entered in their wallet.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutputAddressKind {
    /// A t-address derived from the output script. There is no user address to match, and the
    /// review shows it as it always has.
    #[default]
    Transparent,
    /// A unified address rebuilt on the device from the receivers the host sent plus the receiver
    /// the output pays. The paid receiver is the one bound to the transaction.
    UserEntered,
    /// The Orchard receiver re-encoded alone, because the host sent no receivers. The user cannot
    /// match it to the address they entered, so the review warns before showing it.
    ShieldedReceiverOnly,
    /// An address of one of the user's own seed accounts, proven by decryption or, for a PQ
    /// output, by its Bonsai key's setup tag. There is nothing to match.
    Owned,
    /// A return to the spent external PQ receiver. A deliberate self-payment looks identical,
    /// so the review still shows the amount, account and address.
    PqChange,
    /// An internal address of one of the user's own seed accounts: change, or a note that decrypts
    /// under an internal viewing key. Wallets never show their user an internal address, so the
    /// review shows the output's account instead, and the output must carry one.
    Internal,
}

#[derive(Default)]
pub struct TxOutput {
    pub amount: u64,
    pub address: String,
    /// Internal change omitted from review. External PQ change remains visible.
    pub is_change: bool,
    pub memo: Option<TxOutputMemo>,
    pub pool: TxPool,
    /// Seed account (ZIP 32) this output pays, proven by decryption or, for a PQ output, by its
    /// Bonsai key's setup tag; shown beside the address.
    pub own_account: Option<u32>,
    pub address_kind: OutputAddressKind,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransferType {
    // Transparent inputs spent to transparent recipients.
    PublicToPublic,
    // Transparent inputs shielded into Orchard recipients.
    PublicToPrivate,
    // Orchard notes spent to transparent recipients.
    PrivateToPublic,
    // Orchard notes spent to Orchard recipients.
    PrivateToPrivate,
    // Transfer with both public and private source or recipient pools.
    Mixed,
}

impl TransferType {
    // Classifies the transfer from the source pool and the displayed outputs.
    pub fn classify(from_public: bool, from_private: bool, outputs: &[TxOutput]) -> Self {
        let to_public = outputs
            .iter()
            .any(|output| !output.is_change && output.pool == TxPool::Transparent);
        let to_private = outputs
            .iter()
            .any(|output| !output.is_change && output.pool == TxPool::Orchard);

        if (from_public && from_private) || (to_public && to_private) {
            return TransferType::Mixed;
        }

        match (from_private, to_private) {
            (false, false) => TransferType::PublicToPublic,
            (false, true) => TransferType::PublicToPrivate,
            (true, false) => TransferType::PrivateToPublic,
            (true, true) => TransferType::PrivateToPrivate,
        }
    }

    // Human-readable subtitle shown under the review title.
    pub fn subtitle(self) -> &'static str {
        match self {
            TransferType::PublicToPublic => "Public transfer",
            TransferType::PublicToPrivate => "Transfer from public to private address",
            TransferType::PrivateToPublic => "Transfer from private to public address",
            TransferType::PrivateToPrivate => "Private transfer",
            TransferType::Mixed => "Mixed pool transfer",
        }
    }
}

/// Keep the host's exact ID for every hash. For supported formats only, assume
/// an unfamiliar branch uses NU8 review rules. The device cannot check activation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TransactionBranch(u32);

impl TransactionBranch {
    pub fn new(raw: u32) -> Self {
        Self(raw)
    }

    pub fn rules(self) -> BranchId {
        BranchId::try_from(self.0).unwrap_or(BranchId::Nu8)
    }

    pub fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }
}

#[derive(Default)]
pub struct TxInfo {
    pub tx_version: Option<TxVersion>,
    pub branch_id: Option<TransactionBranch>,
    pub locktime: u32,
    pub sighash_type: u8,
    pub expiry_height: u32,
    pub total_amount: u64,
    /// Fee derived from the parsed amounts, kept for the review that runs after the outputs.
    pub fees: u64,

    pub outputs: Vec<TxOutput>,
    /// Bytes of memo text already kept for the review of this transaction.
    ///
    /// Bounds what the shielded outputs can claim on the heap: the host decides how many memos
    /// there are and how long each one is, and the review holds them all at once.
    pub retained_memo_bytes: usize,
    /// Shielded outputs already accepted for display, across both shielded pools.
    ///
    /// Counted rather than derived from `outputs` so the budget is spent before an address is
    /// encoded: what it bounds is the allocation, so it cannot be read from the allocations already
    /// made. Change notes are counted in `retained_shielded_outputs`.
    pub displayed_shielded_outputs: usize,
    /// Shielded outputs accepted, displayed and change alike; claimed before encoding, as above.
    pub retained_shielded_outputs: usize,
    /// Transparent change seen; at most one, and never beside a shielded change note.
    pub is_change_found: bool,
    pub change_pk_hash: Option<[u8; 20]>,
    /// Account component of the change path the host declared, hardening bit included.
    ///
    /// Kept so the signature can be refused when it would spend from a different account than the
    /// one the hidden change returns to.
    pub change_account: Option<u32>,

    pub prevouts_hash: [u8; 32],
    pub sequence_hash: [u8; 32],
    pub outputs_hash: [u8; 32],
    pub amounts_hash: [u8; 32],
    pub scripts_hash: [u8; 32],

    pub header_digest: [u8; 32],
    pub orchard_digest: [u8; 32],
    pub signature_digest: [u8; 32],

    pub ironwood_digest: [u8; 32],
    pub is_v6: bool,
    pub has_ironwood_bundle: bool,
    /// A ZIP 248 v7 transaction, signed with `compute_v7_transparent_signature_digest` instead of
    /// the v5/v6 digest tree.
    pub is_v7: bool,
    /// ZIP 248 transaction id of a v7 transaction, fixed once its outputs are reviewed. Every v7
    /// signature digest starts from it.
    pub v7_txid: [u8; 32],

    pub orchard_decipher_keys: Option<OrchardDecipherKeys>,
    /// IVKs of the other seed accounts paid, derived once each; wiped with the source keys.
    pub own_account_keys: Vec<OwnAccountKeys>,
}

/// Prepare the review of a transaction that pays only itself: every output is change.
///
/// The review hides change, so it would show no destination and no amount. Each output is shown
/// instead, by its account.
pub fn reveal_self_transfer_outputs(tx_info: &mut TxInfo) -> Result<(), AppSW> {
    reveal_change_outputs(tx_info, |_| true)
}

/// Prepare the review of a transaction that spends shielded value: its transparent change is shown.
///
/// A transparent output is public on chain, so change paid there moves value out of the shielded
/// pools. Returning to the account being spent does not make it private, so the review shows it,
/// with its pool and account, instead of hiding it as change.
pub fn reveal_transparent_change(tx_info: &mut TxInfo) -> Result<(), AppSW> {
    reveal_change_outputs(tx_info, |output| output.pool == TxPool::Transparent)
}

/// Show the change outputs `selected` keeps by the account the change path names rather than by
/// their internal address. That account is the one [`check_change_returns_to_signing_account`] binds
/// to the account being spent, so what the review shows is what the signature requires.
fn reveal_change_outputs(
    tx_info: &mut TxInfo,
    selected: impl Fn(&TxOutput) -> bool,
) -> Result<(), AppSW> {
    if !tx_info
        .outputs
        .iter()
        .any(|output| output.is_change && selected(output))
    {
        return Ok(());
    }

    let account = tx_info.change_account.ok_or_else(|| {
        error!("Revealed change outputs carry no change account");
        AppSW::TechnicalProblem
    })?;
    if (account & !UNHARDENED_MASK) == 0 {
        error!("Revealed change account is not hardened");
        return Err(AppSW::TechnicalProblem);
    }
    let account = account & UNHARDENED_MASK;

    for output in tx_info
        .outputs
        .iter_mut()
        .filter(|output| output.is_change && selected(output))
    {
        output.is_change = false;
        output.own_account = Some(account);
        output.address_kind = OutputAddressKind::Internal;
        // Never displayed; released before the review allocates.
        output.address = String::new();
    }

    Ok(())
}

/// Refuse a signature that would spend from an account other than the one the change returns to.
///
/// A transparent change output is left out of the review unless the transaction spends shielded
/// value, so nothing on screen says where its value goes. That is only acceptable while it comes
/// back to the account being spent; when it is shown, by account, the user can still miss it.
/// Checked at signing rather than while parsing because the transparent outputs are parsed before
/// the shielded bundles, so a shielded spend paying transparent change has no account to compare
/// against yet.
///
/// Every signing path is accepted: BIP-44 for a transparent input, ZIP-32 for an Orchard or an
/// Ironwood action. **Every path that releases a signature must call this** — legacy `HASH_SIGN` and
/// the three PCZT signing handlers alike — since any one of them signs the same approved digest, and
/// a single unchecked path is enough to redirect the whole change amount. It lives here, beside the
/// account it reads, so that a new signing path has one rule to adopt rather than one to copy.
///
/// A hidden shielded output records its account the same way, so this one check covers both pools.
/// That record is what makes the check bite at all on a transaction whose only hidden change is
/// shielded: nothing else sets the account, and an unset account passes. It is not enough that a
/// note counts as change only when it decrypts under the viewing key derived from the key signing
/// the action — that key sits at a path the host chose, so the account it names has to be compared
/// with the account being spent like any other.
pub fn check_change_returns_to_signing_account(
    tx_info: &TxInfo,
    path: &Bip32Path,
) -> Result<(), AppSW> {
    let Some(change_account) = tx_info.change_account else {
        return Ok(());
    };

    if derivation_account(path) != Some(change_account) {
        error!("Change account differs from the signing account");
        return Err(AppSW::ConditionsOfUseNotSatisfied);
    }

    Ok(())
}

/// [`check_change_returns_to_signing_account`] for a PQ input, whose Bonsai key belongs to
/// `account`.
pub fn check_change_returns_to_pq_account(tx_info: &TxInfo, account: u32) -> Result<(), AppSW> {
    match tx_info.change_account {
        // The recorded account keeps its hardening bit.
        Some(change_account) if change_account != account | 0x8000_0000 => {
            error!("Change account differs from the signing account");
            Err(AppSW::ConditionsOfUseNotSatisfied)
        }
        _ => Ok(()),
    }
}

pub enum SupportedTxVersion {
    V4,
    V5,
    V6,
}

impl TxInfo {
    // Call only after header parsing is finished, otherwise it may panic if tx_version or branch_id is not set yet.
    pub fn tx_version(&self) -> SupportedTxVersion {
        if self.is_v6 {
            return SupportedTxVersion::V6;
        }
        match self
            .tx_version
            .expect("TX version should be set at this point of the parsing")
        {
            TxVersion::V4 => SupportedTxVersion::V4,
            TxVersion::V5 => SupportedTxVersion::V5,
            _ => unreachable!(
                "Unsupported transaction version, should have been rejected at version parsing"
            ),
        }
    }
}

#[derive(Default)]
pub struct TrustedInputInfo {
    // Transaction input to catch for a Trusted Input lookup
    pub input_idx: Option<u32>,
    pub is_input_processed: bool,
    pub amount: u64,
    pub tx_id: [u8; 32],
}

#[derive(Default)]
pub struct TxSigningState {
    pub is_tx_parsed_once: bool,
    pub already_signed_input_count: usize,
    pub total_input_count: usize,
}

pub struct PendingVkResponse {
    pub stream_id: [u8; 16],
    pub page: u8,
    pub mode: crate::P2VkMode,
    pub account: u32,
    pub bytes: Vec<u8>,
    pub offset: usize,
}

/// Transaction context holding state between APDU chunks.
pub struct TxContext<'a> {
    is_extra_header_data_set: bool,
    is_finished: bool,
    pub tx_signing_state: TxSigningState,

    pub tx_info: TxInfo,
    pub trusted_input_info: TrustedInputInfo,
    pub hashers: Hashers,

    pub legacy_parser: LegacyParser,
    pub pczt_parser: PcztParser,
    pub legacy_output_parser: LegacyOutputParser,
    pub vk_response: Option<PendingVkResponse>,
    pub is_vk_display_finished: bool,
    pub export_ticks_remaining: u16,
    /// Swap parameters if running in swap mode.
    /// Used to validate the transaction against the Exchange's request.
    pub swap_params: Option<&'a CreateTxParams>,
    /// Whether a signature has already left the device during this run of the app.
    ///
    /// Deliberately outside the scope of [`TxContext::reset`]: a signature cannot be recalled, so
    /// this has to outlive the transaction state a host can reset at will.
    has_released_signature: bool,
    /// The Bonsai key being set up. Not transaction state, so [`TxContext::reset`] keeps it.
    pub bonsai: crate::bonsai::Provisioning,
}

impl<'s> TxContext<'s> {
    pub fn abort_export(&mut self) {
        self.export_ticks_remaining = 0;
        self.vk_response = None;
        self.is_vk_display_finished = false;
        if self.bonsai.is_exporting_key() {
            self.bonsai.reset();
        }
        crate::app_ui::menu::ui_menu_main();
    }

    // Initializes `TxContext` directly at `ptr` without materializing the whole
    // context on the stack during a reset.
    //
    // # Safety
    //
    // `ptr` must be valid for writes, properly aligned, and point to storage
    // for a `TxContext<'s>`.
    #[inline(never)]
    pub unsafe fn init_in_place(
        ptr: *mut TxContext<'s>,
        swap_params: Option<&'s CreateTxParams>,
        mode: LegacyParserMode,
    ) {
        unsafe {
            addr_of_mut!((*ptr).is_extra_header_data_set).write(false);
            addr_of_mut!((*ptr).is_finished).write(false);
            addr_of_mut!((*ptr).tx_signing_state).write(TxSigningState::default());
            addr_of_mut!((*ptr).tx_info).write(TxInfo::default());
            addr_of_mut!((*ptr).trusted_input_info).write(TrustedInputInfo::default());
            addr_of_mut!((*ptr).hashers).write(Hashers::default());
            addr_of_mut!((*ptr).legacy_parser).write(LegacyParser::new(mode));
            addr_of_mut!((*ptr).pczt_parser).write(PcztParser::new());
            addr_of_mut!((*ptr).legacy_output_parser).write(LegacyOutputParser::new());
            addr_of_mut!((*ptr).vk_response).write(None);
            addr_of_mut!((*ptr).is_vk_display_finished).write(false);
            addr_of_mut!((*ptr).export_ticks_remaining).write(0);
            addr_of_mut!((*ptr).swap_params).write(swap_params);
            addr_of_mut!((*ptr).has_released_signature).write(false);
            addr_of_mut!((*ptr).bonsai).write(crate::bonsai::Provisioning::new());
        }
    }

    #[inline(never)]
    pub fn reset(&mut self, mode: LegacyParserMode) {
        // Don't reset home, swap params and has_released_signature, they're not part of TX state
        self.is_extra_header_data_set = false;
        self.is_finished = false;
        self.tx_signing_state = TxSigningState::default();
        self.tx_info = TxInfo::default();
        self.trusted_input_info = TrustedInputInfo::default();
        self.hashers.reset();
        self.legacy_parser = LegacyParser::new(mode);
        self.pczt_parser = PcztParser::new();
        self.legacy_output_parser = LegacyOutputParser::new();
        self.vk_response = None;
        self.is_vk_display_finished = false;
        self.export_ticks_remaining = 0;
    }

    /// Resets the context to start a new transaction, refusing when that would reuse an approval
    /// already spent on a signature.
    ///
    /// Outside swap mode every transaction carries its own on-device review, so signing several in
    /// a row is legitimate. Under swap, the single Exchange approval covers one transaction: the
    /// app validates against `swap_params` instead of displaying anything, and `reset` keeps those
    /// params. A host that stops mid-way through a multi-input transaction, once it holds a
    /// signature, could otherwise start a second transaction against the same approval and have
    /// the user pay twice.
    pub fn reset_for_new_transaction(&mut self, mode: LegacyParserMode) -> Result<(), AppSW> {
        if self.swap_params.is_some() && self.has_released_signature {
            error!("New transaction after a signature was released under a swap approval");
            return Err(AppSW::BadState);
        }

        self.reset(mode);
        Ok(())
    }

    /// Records that a signature has been returned to the host.
    pub fn note_signature_released(&mut self) {
        self.has_released_signature = true;
    }

    pub fn set_transaction_trusted_input_idx(&mut self, idx: u32) {
        self.trusted_input_info.input_idx = idx.into();
    }

    // Get signing finished or rejected by user status
    pub fn is_finished(&self) -> bool {
        self.is_finished
    }

    pub fn set_finished(&mut self) {
        self.is_finished = true;
    }

    pub fn is_extra_header_data_set(&self) -> bool {
        self.is_extra_header_data_set
    }

    pub fn set_extra_header_data(&mut self) {
        self.is_extra_header_data_set = true;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AppSW, OutputAddressKind, TxInfo, TxOutput, TxPool, reveal_self_transfer_outputs,
        reveal_transparent_change,
    };
    use alloc::string::ToString;
    use alloc::vec;
    use ledger_device_sdk::testing::TestType;

    const HARDENED: u32 = 0x8000_0000;

    fn change_output() -> TxOutput {
        TxOutput {
            amount: 5000,
            address: "u1internal".to_string(),
            is_change: true,
            ..Default::default()
        }
    }

    fn tx_paying_itself(change_account: Option<u32>) -> TxInfo {
        TxInfo {
            outputs: vec![change_output(), change_output()],
            change_account,
            ..Default::default()
        }
    }

    /// Every revealed output is shown by the change path's account, never by its address.
    #[test_case]
    const SELF_TRANSFER_IS_SHOWN_BY_ACCOUNT: TestType = TestType {
        modname: module_path!(),
        name: "self_transfer_is_shown_by_account",
        f: || {
            let mut tx_info = tx_paying_itself(Some(HARDENED | 2));
            reveal_self_transfer_outputs(&mut tx_info).map_err(|_| ())?;
            for output in tx_info.outputs.iter() {
                if output.is_change
                    || output.own_account != Some(2)
                    || output.address_kind != OutputAddressKind::Internal
                    || !output.address.is_empty()
                {
                    return Err(());
                }
            }
            Ok(())
        },
    };

    /// Outputs that are all change but name no account cannot be shown, so the review is refused.
    #[test_case]
    const SELF_TRANSFER_WITHOUT_ACCOUNT_IS_REFUSED: TestType = TestType {
        modname: module_path!(),
        name: "self_transfer_without_account_is_refused",
        f: || {
            let mut tx_info = tx_paying_itself(None);
            match reveal_self_transfer_outputs(&mut tx_info) {
                Err(AppSW::TechnicalProblem) => Ok(()),
                _ => Err(()),
            }
        },
    };

    /// An unhardened account is not one the change path checks allow, so it is refused too.
    #[test_case]
    const SELF_TRANSFER_WITH_UNHARDENED_ACCOUNT_IS_REFUSED: TestType = TestType {
        modname: module_path!(),
        name: "self_transfer_with_unhardened_account_is_refused",
        f: || {
            let mut tx_info = tx_paying_itself(Some(2));
            match reveal_self_transfer_outputs(&mut tx_info) {
                Err(AppSW::TechnicalProblem) => Ok(()),
                _ => Err(()),
            }
        },
    };

    /// A transaction without outputs has nothing to reveal and needs no account.
    #[test_case]
    const SELF_TRANSFER_WITHOUT_OUTPUTS_NEEDS_NO_ACCOUNT: TestType = TestType {
        modname: module_path!(),
        name: "self_transfer_without_outputs_needs_no_account",
        f: || {
            let mut tx_info = TxInfo::default();
            reveal_self_transfer_outputs(&mut tx_info).map_err(|_| ())
        },
    };

    fn shielded_output(is_change: bool) -> TxOutput {
        TxOutput {
            pool: TxPool::Orchard,
            is_change,
            ..change_output()
        }
    }

    /// Transparent change is shown by its account; the shielded outputs keep their role.
    #[test_case]
    const TRANSPARENT_CHANGE_IS_SHOWN_BY_ACCOUNT: TestType = TestType {
        modname: module_path!(),
        name: "transparent_change_is_shown_by_account",
        f: || {
            let mut tx_info = TxInfo {
                outputs: vec![
                    shielded_output(false),
                    change_output(),
                    shielded_output(true),
                ],
                change_account: Some(HARDENED | 1),
                ..Default::default()
            };
            reveal_transparent_change(&mut tx_info).map_err(|_| ())?;
            let [recipient, transparent_change, shielded_change] = &tx_info.outputs[..] else {
                return Err(());
            };
            let shown = !transparent_change.is_change
                && transparent_change.own_account == Some(1)
                && transparent_change.address_kind == OutputAddressKind::Internal
                && transparent_change.address.is_empty()
                && transparent_change.pool == TxPool::Transparent;
            let untouched = !recipient.is_change
                && recipient.own_account.is_none()
                && shielded_change.is_change
                && shielded_change.own_account.is_none();
            if shown && untouched { Ok(()) } else { Err(()) }
        },
    };

    /// Without transparent change there is nothing to reveal, so no account is needed.
    #[test_case]
    const NO_TRANSPARENT_CHANGE_NEEDS_NO_ACCOUNT: TestType = TestType {
        modname: module_path!(),
        name: "no_transparent_change_needs_no_account",
        f: || {
            let mut tx_info = TxInfo {
                outputs: vec![shielded_output(false), shielded_output(true)],
                ..Default::default()
            };
            reveal_transparent_change(&mut tx_info).map_err(|_| ())?;
            if tx_info.outputs[1].is_change {
                Ok(())
            } else {
                Err(())
            }
        },
    };

    /// Transparent change that names no account cannot be shown, so the review is refused.
    #[test_case]
    const TRANSPARENT_CHANGE_WITHOUT_ACCOUNT_IS_REFUSED: TestType = TestType {
        modname: module_path!(),
        name: "transparent_change_without_account_is_refused",
        f: || {
            let mut tx_info = TxInfo {
                outputs: vec![shielded_output(false), change_output()],
                ..Default::default()
            };
            match reveal_transparent_change(&mut tx_info) {
                Err(AppSW::TechnicalProblem) => Ok(()),
                _ => Err(()),
            }
        },
    };
}
