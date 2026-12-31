//! Ironwood PCZT action parser for V6 and V7.
//!
//! Structural mirror of `orchard.rs` for the second Orchard-shaped pool introduced
//! by Ironwood/NU6.3.

use super::*;
use crate::parser::compute::{V7_BUNDLE_IRONWOOD, compute_v7_shielded_signature_digest};
use crate::parser::personalization::ZCASH_IRONWOOD_HASH_PERSONALIZATION_V7;
use crate::parser::personalization::{
    ZCASH_IRONWOOD_ACTIONS_COMPACT_HASH_PERSONALIZATION,
    ZCASH_IRONWOOD_ACTIONS_MEMOS_HASH_PERSONALIZATION,
    ZCASH_IRONWOOD_ACTIONS_NONCOMPACT_HASH_PERSONALIZATION, ZCASH_IRONWOOD_HASH_PERSONALIZATION,
};
use crate::tx::TxOutputMemo;
use ::orchard::bundle::BundleVersion;

impl PcztParser {
    #[inline(never)]
    pub(super) fn parse_ironwood_actions_start(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        debug!("PCZT ironwood actions start");

        if !ctx.tx_info.is_v6 && !ctx.tx_info.is_v7 {
            return Err(ParserError::from_str("Ironwood bundle on a V5 transaction"));
        }

        let action_count: usize = ok!(CompactSize::read_t(&mut *reader));
        if action_count > MAX_PCZT_IRONWOOD_ACTIONS_NUMBER {
            return Err(ParserError::from_str("Too many PCZT ironwood actions"));
        }

        debug!("PCZT ironwood action count: {}", action_count);

        // A swap is transparent only. Refusing its shielded actions here, before any of them is
        // decrypted, keeps every later answer of a swap independent of the account's keys.
        if action_count != 0 && ctx.swap_params.is_some() {
            ok!(Err::<(), _>(crate::swap::shielded_bundle_error()));
        }

        if reader.remaining_len() != 0 {
            return Err(ParserError::from_str(
                "Unexpected PCZT ironwood action data after action count",
            ));
        }

        self.pczt_finished = false;

        self.reset_ironwood_bundle_state(action_count);

        // Reserved up front, while the heap is least fragmented and before the per-action
        // allocations begin: growing this vector by doubling mid-bundle asks for a contiguous block
        // twice the size of the one it replaces, at the point the parse has carved the heap up the
        // most. Reserving also makes a bundle the device cannot hold fail with a status word here,
        // rather than through the allocator, whose exhaustion exits the application instead.
        self.ironwood_signing_records
            .try_reserve_exact(action_count)
            .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
        if action_count != 0 {
            ensure_heap_headroom(SHIELDED_ACTIONS_HEAP_HEADROOM).map_err(ParserError::from_sw)?;
        }

        // A V6 transaction spending only Orchard notes carries an empty Ironwood bundle. The flag
        // stays clear so `compute.rs` supplies the empty digest, and finalizing runs the review.
        if action_count == 0 {
            return self.finalize_ironwood_actions(ctx);
        }

        self.has_ironwood_bundle = true;
        ctx.tx_info.has_ironwood_bundle = true;

        {
            ok!(ctx
                .hashers
                .tx_compact_hasher
                .init_with_perso(ZCASH_IRONWOOD_ACTIONS_COMPACT_HASH_PERSONALIZATION));
            ok!(ctx
                .hashers
                .tx_memo_hasher
                .init_with_perso(ZCASH_IRONWOOD_ACTIONS_MEMOS_HASH_PERSONALIZATION));
            ok!(ctx
                .hashers
                .tx_non_compact_hasher
                .init_with_perso(ZCASH_IRONWOOD_ACTIONS_NONCOMPACT_HASH_PERSONALIZATION));

            let personalization = if ctx.tx_info.is_v7 {
                ZCASH_IRONWOOD_HASH_PERSONALIZATION_V7
            } else {
                ZCASH_IRONWOOD_HASH_PERSONALIZATION
            };
            ok!(ctx.hashers.ironwood_hasher.init_with_perso(personalization));

            self.state = PcztParserState::WaitIronwoodAction;
        }

        Ok(())
    }

    #[inline(never)]
    pub(super) fn parse_ironwood_action(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        ok!(reader.read_exact(&mut self.current_action.cv_net));
        ok!(ctx
            .hashers
            .tx_non_compact_hasher
            .update(&self.current_action.cv_net));
        debug!(
            "PCZT ironwood action #{} cv_net: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.cv_net)
        );

        ok!(reader.read_exact(&mut self.current_action.nullifier));
        ok!(ctx
            .hashers
            .tx_compact_hasher
            .update(&self.current_action.nullifier));
        debug!(
            "PCZT ironwood action #{} nullifier: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.nullifier)
        );

        ok!(reader.read_exact(&mut self.current_action.rk));
        ok!(ctx
            .hashers
            .tx_non_compact_hasher
            .update(&self.current_action.rk));
        debug!(
            "PCZT ironwood action #{} rk: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.rk)
        );

        ok!(reader.read_exact(&mut self.current_action.spend_recipient));
        debug!(
            "PCZT ironwood action #{} spend recipient: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.spend_recipient)
        );

        self.current_action.spend_value = self.read_ironwood_value(
            reader,
            "Bad PCZT ironwood spend value",
            "PCZT ironwood spend value out of range",
        )?;
        debug!(
            "PCZT ironwood action #{} spend value: {}",
            self.ironwood_action_parsed_count, self.current_action.spend_value
        );

        ok!(reader.read_exact(&mut self.current_action.spend_rho));
        debug!(
            "PCZT ironwood action #{} spend rho: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.spend_rho)
        );

        ok!(reader.read_exact(&mut self.current_action.spend_rseed));
        debug!(
            "PCZT ironwood action #{} spend rseed: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.spend_rseed)
        );

        let mut alpha = [0u8; 32];
        ok!(reader.read_exact(&mut alpha));
        self.current_action.alpha = Some(alpha);

        Self::ensure_ironwood_apdu_group_end(reader)?;
        self.state = PcztParserState::WaitIronwoodZip32Derivation;

        Ok(())
    }

    #[inline(never)]
    pub(super) fn parse_ironwood_output(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        ok!(reader.read_exact(&mut self.current_action.cmx));
        ok!(ctx
            .hashers
            .tx_compact_hasher
            .update(&self.current_action.cmx));
        debug!(
            "PCZT ironwood action #{} cmx: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.cmx)
        );

        ok!(reader.read_exact(&mut self.current_action.ephemeral_key));
        ok!(ctx
            .hashers
            .tx_compact_hasher
            .update(&self.current_action.ephemeral_key));
        debug!(
            "PCZT ironwood action #{} ephemeral_key: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.ephemeral_key)
        );

        Self::ensure_ironwood_apdu_group_end(reader)?;
        self.state = PcztParserState::WaitIronwoodEncCiphertextLen;

        Ok(())
    }

    #[inline(never)]
    pub(super) fn parse_ironwood_output_metadata(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        const OUTPUT_METADATA_WITHOUT_RCV_LEN: usize = ORCHARD_RAW_ADDRESS_SIZE + 8 + 32;
        const OUTPUT_METADATA_WITH_RCV_LEN: usize = OUTPUT_METADATA_WITHOUT_RCV_LEN + 32;
        const OUTPUT_METADATA_WITH_NOTE_VERSION_LEN: usize = OUTPUT_METADATA_WITH_RCV_LEN + 1;

        // The extension block follows the version byte, which keeps the two optional parts apart.
        let has_note_version = match reader.remaining_len() {
            OUTPUT_METADATA_WITHOUT_RCV_LEN => {
                return Err(ParserError::from_str("Missing PCZT ironwood rcv"));
            }
            OUTPUT_METADATA_WITH_RCV_LEN => false,
            len if len >= OUTPUT_METADATA_WITH_NOTE_VERSION_LEN => true,
            _ => {
                return Err(ParserError::from_str(
                    "Bad PCZT ironwood output metadata length",
                ));
            }
        };

        self.read_ironwood_output_fields(reader)?;

        if has_note_version {
            self.current_action.note_plaintext_version = ok!(reader.read_u8());
            // The Ironwood value pool carries V3 note plaintexts only, so a metadata byte
            // announcing anything else describes a note this bundle cannot hold.
            if self.current_action.note_plaintext_version != NOTE_VERSION_IRONWOOD {
                return Err(ParserError::from_str(
                    "Bad PCZT ironwood notePlaintextVersion",
                ));
            }
        }

        let extensions = parse_output_extensions(reader, OutputKind::Shielded)?;
        self.current_action.output_account = extensions.account;
        self.current_action.output_user_address = extensions.user_address;
        Self::ensure_ironwood_apdu_group_end(reader)?;
        if let Some(account) = self.current_action.output_account {
            self.prepare_own_account_keys(ctx, account)?;
        }
        self.finish_current_ironwood_action(ctx)
    }

    /// Reads the fields common to both the 115-byte and 116-byte output-metadata packets:
    /// `output_recipient`, `output_value`, `output_rseed`, and `rcv`.
    fn read_ironwood_output_fields(
        &mut self,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        ok!(reader.read_exact(&mut self.current_action.output_recipient));
        debug!(
            "PCZT ironwood action #{} recipient: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&self.current_action.output_recipient)
        );

        self.current_action.output_value = self.read_ironwood_value(
            reader,
            "Bad PCZT ironwood output value",
            "PCZT ironwood output value out of range",
        )?;
        debug!(
            "PCZT ironwood action #{} output value: {}",
            self.ironwood_action_parsed_count, self.current_action.output_value
        );

        let mut rseed = [0u8; 32];
        ok!(reader.read_exact(&mut rseed));
        debug!(
            "PCZT ironwood action #{} output rseed: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&rseed)
        );
        self.current_action.output_rseed = Some(rseed);

        let mut rcv = [0u8; 32];
        ok!(reader.read_exact(&mut rcv));
        debug!(
            "PCZT ironwood action #{} rcv: {}",
            self.ironwood_action_parsed_count,
            HexSlice(&rcv)
        );
        self.current_action.rcv = Some(rcv);

        Ok(())
    }

    pub(super) fn parse_ironwood_enc_ciphertext_len(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let size: usize = ok!(CompactSize::read_t(&mut *reader));

        if size != ORCHARD_ENC_CIPHERTEXT_SIZE {
            return Err(ParserError::from_str(
                "Bad PCZT ironwood enc_ciphertext size",
            ));
        }

        debug!(
            "PCZT ironwood action #{} enc_ciphertext size: {}",
            self.ironwood_action_parsed_count, size
        );

        self.state = PcztParserState::ProcessIronwoodEncCiphertext;
        if reader.remaining_len() == 0 {
            return Err(ParserError::from_str(
                "Missing PCZT ironwood enc_ciphertext bytes",
            ));
        }

        self.parse_ironwood_enc_ciphertext(ctx, reader)
    }

    pub(super) fn parse_ironwood_enc_ciphertext(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let Some(bytes) = self.read_large_ironwood_vec(reader, ORCHARD_ENC_CIPHERTEXT_SIZE)? else {
            return Ok(());
        };

        self.finish_ironwood_enc_ciphertext(ctx, bytes)?;
        Self::ensure_ironwood_apdu_group_end(reader)
    }

    pub(super) fn parse_ironwood_out_ciphertext_len(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let size: usize = ok!(CompactSize::read_t(&mut *reader));

        if size != ORCHARD_OUT_CIPHERTEXT_SIZE {
            return Err(ParserError::from_str(
                "Bad PCZT ironwood out_ciphertext size",
            ));
        }

        debug!(
            "PCZT ironwood action #{} out_ciphertext size: {}",
            self.ironwood_action_parsed_count, size
        );

        self.state = PcztParserState::ProcessIronwoodOutCiphertext;
        if reader.remaining_len() == 0 {
            return Err(ParserError::from_str(
                "Missing PCZT ironwood out_ciphertext bytes",
            ));
        }

        self.parse_ironwood_out_ciphertext(ctx, reader)
    }

    pub(super) fn parse_ironwood_out_ciphertext(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let Some(bytes) = self.read_large_ironwood_vec(reader, ORCHARD_OUT_CIPHERTEXT_SIZE)? else {
            return Ok(());
        };

        self.finish_ironwood_out_ciphertext(ctx, bytes)?;
        Self::ensure_ironwood_apdu_group_end(reader)
    }

    pub(super) fn parse_ironwood_trailer(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let flags = ok!(orchard_component::read_flags(
            &mut *reader,
            BundleVersion::ironwood_v3()
        ));
        self.current_action.flags = ok!(
            flags.to_byte(BundleVersion::ironwood_v3()).ok_or(()),
            "invalid Ironwood flags"
        );
        debug!("PCZT ironwood flags: {:02x}", self.current_action.flags);
        if ctx.tx_info.is_v7 {
            self.check_v7_flags(
                &flags,
                self.ironwood_spend_value_sum,
                self.ironwood_output_value_sum,
            )?;
        }
        if ctx.tx_info.is_v7 && !flags.cross_address_enabled() {
            self.output_refused |= self.ironwood_requires_cross_address;
            for action in &mut self.ironwood_signing_records {
                if action.signer == ActionSigner::RestrictedOutput {
                    action.signer = ActionSigner::Device;
                }
            }
        }

        self.current_action.value_sum_magnitude = ok!(reader.read_u64_le());
        debug!(
            "PCZT ironwood value_sum magnitude: {}",
            self.current_action.value_sum_magnitude
        );

        self.finish_ironwood_value_sum_sign(ok!(reader.read_u8()))?;

        let mut anchor = [0u8; 32];
        ok!(reader.read_exact(&mut anchor));
        Self::ensure_ironwood_apdu_group_end(reader)?;
        self.finish_ironwood_anchor(ctx, &anchor)
    }

    fn ensure_ironwood_apdu_group_end(reader: &ByteReader<'_>) -> Result<(), ParserError> {
        if reader.remaining_len() != 0 {
            return Err(ParserError::from_str(
                "Unexpected data after PCZT ironwood APDU field group",
            ));
        }

        Ok(())
    }

    fn read_ironwood_value(
        &self,
        reader: &mut ByteReader<'_>,
        read_error: &'static str,
        range_error: &'static str,
    ) -> Result<u64, ParserError> {
        let mut value_bytes = [0u8; 8];
        reader
            .read_exact(&mut value_bytes)
            .map_err(|_| ParserError::from_str(read_error))?;
        let value = Zatoshis::from_nonnegative_i64_le_bytes(value_bytes)
            .map_err(|_| ParserError::from_str(range_error))?;
        Ok(value.into_u64())
    }

    /// Accumulates a large ciphertext field across multiple APDU packets.
    ///
    /// Reuses `pool_field_bytes`, the same buffer used by `read_large_orchard_vec`. This is
    /// safe because Ironwood parsing only begins after Orchard parsing is complete (enforced by
    /// the state machine: only reachable from `OrchardActionsDone`), and each successful read
    /// drains the buffer via `mem::take`.
    fn read_large_ironwood_vec(
        &mut self,
        reader: &mut ByteReader<'_>,
        size: usize,
    ) -> Result<Option<Vec<u8>>, ParserError> {
        let missing = size.saturating_sub(self.pool_field_bytes.len());

        if missing > 0 {
            let to_read = cmp::min(missing, reader.remaining_len());
            if to_read == 0 {
                debug!(
                    "Need more PCZT ironwood Vec bytes, currently read: {}",
                    self.pool_field_bytes.len()
                );
                return Ok(None);
            }

            let offset = self.pool_field_bytes.len();
            // Reserved whole and fallibly: per-packet growth over-allocates, holds both blocks at
            // once, and exits the app on failure.
            self.pool_field_bytes
                .try_reserve_exact(missing)
                .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
            self.pool_field_bytes.resize(offset + to_read, 0);
            ok!(reader.read_exact(&mut self.pool_field_bytes[offset..]));
        }

        if self.pool_field_bytes.len() == size {
            Ok(Some(mem::take(&mut self.pool_field_bytes)))
        } else {
            Ok(None)
        }
    }

    pub(super) fn reset_current_ironwood_action(&mut self) {
        self.current_action.cv_net = [0; 32];
        self.current_action.nullifier = [0; 32];
        self.current_action.rk = [0; 32];
        self.current_action.spend_value = 0;
        self.current_action.spend_recipient = [0; ORCHARD_RAW_ADDRESS_SIZE];
        self.current_action.spend_rho = [0; 32];
        self.current_action.spend_rseed = [0; 32];
        self.current_action.rcv = None;
        self.current_action.output_rseed = None;
        self.current_action.cmx = [0; 32];
        self.current_action.ephemeral_key = [0; 32];
        self.current_action.out_ciphertext = None;
        self.current_action.output_recipient = [0; ORCHARD_RAW_ADDRESS_SIZE];
        self.current_action.output_value = 0;
        self.current_action.enc_ciphertext.clear();
        self.current_action.alpha = None;
        self.current_action.path = None;
        self.current_action.note_plaintext_version = NOTE_VERSION_IRONWOOD;
        self.current_action.output_account = None;
        self.current_action.output_user_address = None;
    }

    pub(super) fn reset_ironwood_bundle_state(&mut self, action_count: usize) {
        self.ironwood_action_count = action_count;
        self.ironwood_action_parsed_count = 0;
        self.ironwood_requires_cross_address = false;
        for record in self.ironwood_signing_records.iter_mut() {
            record.alpha = [0u8; 32];
        }
        self.ironwood_signing_records.clear();
        self.ironwood_signed_action_count = 0;
        self.ironwood_signature_digest = None;
        self.ironwood_value_balance = 0;
        self.ironwood_spend_value_sum = 0;
        self.ironwood_output_value_sum = 0;
        self.current_action.flags = 0;
        self.current_action.value_sum_magnitude = 0;
        self.reset_current_ironwood_action();
        self.pool_field_bytes.clear();
    }

    #[inline(never)]
    fn finish_ironwood_enc_ciphertext(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        enc_ciphertext: Vec<u8>,
    ) -> Result<(), ParserError> {
        if enc_ciphertext.len() != ORCHARD_ENC_CIPHERTEXT_SIZE {
            return Err(ParserError::from_str(
                "Bad PCZT ironwood enc_ciphertext length",
            ));
        }

        ok!(ctx
            .hashers
            .tx_compact_hasher
            .update(&enc_ciphertext[..ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE]));

        ok!(ctx.hashers.tx_memo_hasher.update(
            &enc_ciphertext[ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE..ORCHARD_ENC_CIPHERTEXT_TAG_OFFSET]
        ));
        ok!(ctx
            .hashers
            .tx_non_compact_hasher
            .update(&enc_ciphertext[ORCHARD_ENC_CIPHERTEXT_TAG_OFFSET..]));

        debug!(
            "PCZT ironwood action #{} enc_ciphertext data hashed",
            self.ironwood_action_parsed_count
        );

        self.current_action.enc_ciphertext = enc_ciphertext;
        self.state = PcztParserState::WaitIronwoodOutCiphertextLen;

        Ok(())
    }

    #[inline(never)]
    fn finish_ironwood_out_ciphertext(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        out_ciphertext: Vec<u8>,
    ) -> Result<(), ParserError> {
        if out_ciphertext.len() != ORCHARD_OUT_CIPHERTEXT_SIZE {
            return Err(ParserError::from_str(
                "Bad PCZT ironwood out_ciphertext length",
            ));
        }

        let out_ciphertext: [u8; ORCHARD_OUT_CIPHERTEXT_SIZE] = out_ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| ParserError::from_str("Bad PCZT ironwood out_ciphertext length"))?;

        ok!(ctx.hashers.tx_non_compact_hasher.update(&out_ciphertext));

        self.current_action.out_ciphertext = Some(out_ciphertext);
        self.state = PcztParserState::WaitIronwoodOutputMetadata;

        Ok(())
    }

    #[inline(never)]
    fn finish_current_ironwood_action(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
    ) -> Result<(), ParserError> {
        let out_ciphertext = self
            .current_action
            .out_ciphertext
            .ok_or_else(|| ParserError::from_str("Missing PCZT ironwood out_ciphertext"))?;
        if self.current_action.enc_ciphertext.len() != ORCHARD_ENC_CIPHERTEXT_SIZE {
            return Err(ParserError::from_str(
                "Missing PCZT ironwood enc_ciphertext for decryption",
            ));
        }

        self.verify_current_ironwood_cv_net()?;
        let same_receiver =
            self.current_action.spend_recipient == self.current_action.output_recipient;
        self.ironwood_requires_cross_address |= !same_receiver;
        let signer = if self.current_action.spend_value != 0 {
            self.verify_current_ironwood_spend_nullifier(ctx)?;
            ActionSigner::Device
        } else if ctx.tx_info.is_v7 && same_receiver && self.current_action.output_value != 0 {
            self.prepare_output_spend_key()?;
            if self.check_ironwood_output_spend(ctx).is_ok() {
                ActionSigner::RestrictedOutput
            } else {
                // A host-signed output spend is only possible in an unrestricted bundle.
                self.ironwood_requires_cross_address = true;
                ActionSigner::Host
            }
        } else {
            ActionSigner::Host
        };
        // Move the enc_ciphertext buffer out of `self` for the validation call: it already
        // lives on the heap, so borrowing it keeps 580 bytes off this frame while the
        // validation path still takes `&mut self`.
        let enc_ciphertext = core::mem::take(&mut self.current_action.enc_ciphertext);
        self.validate_current_ironwood_output(ctx, &enc_ciphertext, &out_ciphertext)?;
        // The next action brings its own buffer. Release this one before PQ inputs arrive.
        drop(enc_ciphertext);

        self.ironwood_spend_value_sum = self
            .ironwood_spend_value_sum
            .checked_add(self.current_action.spend_value)
            .ok_or_else(|| ParserError::from_str("PCZT ironwood spend value sum overflow"))?;
        self.ironwood_output_value_sum = self
            .ironwood_output_value_sum
            .checked_add(self.current_action.output_value)
            .ok_or_else(|| ParserError::from_str("PCZT ironwood output value sum overflow"))?;

        debug!(
            "PCZT ironwood action #{} non-compact data hashed",
            self.ironwood_action_parsed_count
        );

        let alpha = self
            .current_action
            .alpha
            .take()
            .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
        let path = self
            .current_action
            .path
            .take()
            .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;

        self.ironwood_signing_records
            .push(PcztIronwoodActionSigningRecord {
                alpha,
                path,
                signer,
                signed: false,
            });
        self.reset_current_ironwood_action();
        self.ironwood_action_parsed_count = self.ironwood_action_parsed_count.saturating_add(1);

        if self.ironwood_action_parsed_count == self.ironwood_action_count {
            self.state = PcztParserState::WaitIronwoodTrailer;
        } else {
            self.state = PcztParserState::WaitIronwoodAction;
        }

        Ok(())
    }

    fn current_ironwood_compact_action(&self, enc_ciphertext: &[u8]) -> OrchardCompactAction {
        let mut enc_ciphertext_prefix = [0u8; ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE];
        enc_ciphertext_prefix
            .copy_from_slice(&enc_ciphertext[..ORCHARD_NOTE_PLAINTEXT_PREFIX_SIZE]);

        OrchardCompactAction {
            nullifier: self.current_action.nullifier,
            cmx: self.current_action.cmx,
            ephemeral_key: self.current_action.ephemeral_key,
            enc_ciphertext_prefix,
        }
    }

    #[inline(never)]
    fn try_decipher_current_ironwood_output(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        enc_ciphertext: &[u8],
        out_ciphertext: &[u8; ORCHARD_OUT_CIPHERTEXT_SIZE],
        work: &mut RecognitionWork,
        retention: &mut common::OutputRetention,
    ) -> Result<bool, ParserError> {
        let Some(keys) = ctx.tx_info.orchard_decipher_keys.as_ref() else {
            debug!("No PCZT ironwood decipher keys available");
            return Ok(false);
        };

        let network = keys.network;
        let action = OrchardActionCiphertext {
            compact: self.current_ironwood_compact_action(enc_ciphertext),
            rk: self.current_action.rk,
            cv_net: self.current_action.cv_net,
            enc_ciphertext,
            out_ciphertext: *out_ciphertext,
        };

        // Change is hidden from the review, so its whole ciphertext is authenticated, not only the
        // compact prefix that carries the value: the signed transaction must hold a note the
        // wallet can decrypt.
        match decipher_change_with_ivk_tracked(
            &keys.internal_ivk,
            &action,
            NOTE_VERSION_IRONWOOD,
            work,
        ) {
            Ok(Some(output)) => {
                // Recognizing change costs what recovering a sent output costs: the OVK attempt,
                // then the recovery steps the IVK decryption does not run.
                ledger_zcash_crypto::orchard::mirror_ovk_attempt(&keys.external_ovk, &action);
                self.complete_output_recognition(keys, work, NOTE_VERSION_IRONWOOD, enc_ciphertext);
                self.validate_deciphered_ironwood_output(&output)?;
                self.push_deciphered_ironwood_output(ctx, output, network, true, retention)?;
                return Ok(true);
            }
            Ok(None) => debug!("PCZT ironwood internal IVK decryption did not match"),
            Err(ledger_zcash_crypto::Error::OutOfMemory) => {
                return Err(ParserError::from_sw(AppSW::NotEnoughMemorySpace));
            }
            Err(err) => debug!("PCZT ironwood internal IVK decryption failed: {:?}", err),
        }

        if work.ivk_opened() {
            // The OVK cannot open a note the IVK opened and rejected into anything else.
            ledger_zcash_crypto::orchard::mirror_ovk_attempt(&keys.external_ovk, &action);
            return Ok(false);
        }

        match decipher_value_with_ovk_tracked(
            &keys.external_ovk,
            &action,
            NOTE_VERSION_IRONWOOD,
            work,
        ) {
            Ok(Some(output)) => {
                self.validate_deciphered_ironwood_output(&output)?;
                self.push_deciphered_ironwood_output(ctx, output, network, false, retention)?;
                return Ok(true);
            }
            Ok(None) => debug!("PCZT ironwood external OVK recovery did not match"),
            Err(ledger_zcash_crypto::Error::OutOfMemory) => {
                return Err(ParserError::from_sw(AppSW::NotEnoughMemorySpace));
            }
            Err(err) => debug!("PCZT ironwood OVK recovery failed: {:?}", err),
        }

        Ok(false)
    }

    #[inline(never)]
    fn validate_current_ironwood_output(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        enc_ciphertext: &[u8],
        out_ciphertext: &[u8; ORCHARD_OUT_CIPHERTEXT_SIZE],
    ) -> Result<(), ParserError> {
        if let Some(account) = self.current_action.output_account {
            let (output, address_kind) = self.recognize_own_account_output(
                ctx.tx_info,
                account,
                enc_ciphertext,
                out_ciphertext,
                NOTE_VERSION_IRONWOOD,
                "PCZT ironwood output does not belong to the declared account",
            )?;
            self.validate_deciphered_ironwood_output(&output)?;
            // Its budgets and memory are shared with the undeclared outputs before it, whose
            // recognition must not reach the host, so running out of them waits for the review.
            let pushed = push_own_account_output(
                ctx.tx_info,
                output,
                account,
                address_kind,
                self.current_action.output_user_address.as_ref(),
            );
            self.defer_output_refusal(pushed);
            return Ok(());
        }

        let recognized =
            self.recognize_undeclared_ironwood_output(ctx, enc_ciphertext, out_ciphertext);
        self.defer_output_refusal(recognized);
        Ok(())
    }

    fn recognize_undeclared_ironwood_output(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        enc_ciphertext: &[u8],
        out_ciphertext: &[u8; ORCHARD_OUT_CIPHERTEXT_SIZE],
    ) -> Result<(), ParserError> {
        // A zero-valued output is settled by its commitment alone, before any decryption, so how
        // long it takes never depends on whether it pays the account.
        if self.current_action.output_value == 0 {
            return self.validate_current_ironwood_dummy_output().map(|_| ());
        }

        let mut work = RecognitionWork::default();
        let mut retention = common::OutputRetention::default();
        let recognized = self.try_decipher_current_ironwood_output(
            ctx,
            enc_ciphertext,
            out_ciphertext,
            &mut work,
            &mut retention,
        );
        if matches!(recognized, Ok(true)) {
            return Ok(());
        }

        // Refused before its ciphertext opened, or after: either way it finishes what a
        // recognized output runs, so the refusal takes as long.
        self.pad_refused_output_recognition(
            ctx,
            &mut work,
            &retention,
            NOTE_VERSION_IRONWOOD,
            enc_ciphertext,
        );
        recognized?;
        Err(ParserError::from_str(
            "PCZT ironwood output could not be decrypted",
        ))
    }

    #[inline(never)]
    fn validate_current_ironwood_dummy_output(&self) -> Result<bool, ParserError> {
        if self.current_action.output_value != 0 {
            return Ok(false);
        }

        let Some(rseed) = self.current_action.output_rseed else {
            return Err(ParserError::from_str("Missing PCZT ironwood output rseed"));
        };

        // Ironwood dummies are V3 notes like every other note in this pool, so the commitment
        // uses the V3 trapdoor unconditionally.
        let expected_cmx = ledger_zcash_crypto::orchard_note_commitment_v3_bytes(
            &self.current_action.output_recipient,
            self.current_action.output_value,
            &self.current_action.nullifier,
            &rseed,
        )
        .map_err(Self::map_ironwood_commitment_error)?;

        if expected_cmx != self.current_action.cmx {
            debug!(
                "PCZT ironwood dummy output cmx mismatch: expected {}, actual {}",
                HexSlice(&expected_cmx),
                HexSlice(&self.current_action.cmx)
            );
            return Err(ParserError::from_str(
                "PCZT ironwood dummy output cmx mismatch",
            ));
        }

        // A dummy output pays nobody, so a user address on it describes nothing real.
        if self.current_action.output_user_address.is_some() {
            return Err(refused_user_address());
        }

        debug!("PCZT ironwood dummy output accepted");
        Ok(true)
    }

    fn map_ironwood_commitment_error(err: ledger_zcash_crypto::Error) -> ParserError {
        match err {
            ledger_zcash_crypto::Error::MalformedPallasBase => {
                ParserError::from_str("Bad PCZT ironwood dummy nullifier")
            }
            ledger_zcash_crypto::Error::MalformedPallasPoint
            | ledger_zcash_crypto::Error::InvalidDiversifyHashPoint => {
                ParserError::from_str("Bad PCZT ironwood output recipient")
            }
            ledger_zcash_crypto::Error::MalformedPallasScalar
            | ledger_zcash_crypto::Error::InvalidKeyDiscarded => {
                ParserError::from_str("Bad PCZT ironwood output rseed")
            }
            _ => ParserError::from_sw(AppSW::TechnicalProblem),
        }
    }

    fn validate_deciphered_ironwood_output(
        &self,
        output: &DecipheredOrchardOutput,
    ) -> Result<(), ParserError> {
        if output.value != self.current_action.output_value {
            return Err(ParserError::from_str("PCZT ironwood output value mismatch"));
        }

        if output.raw_address != self.current_action.output_recipient {
            debug!(
                "PCZT ironwood output recipient mismatch: expected {}, decrypted {}",
                HexSlice(&self.current_action.output_recipient),
                HexSlice(&output.raw_address)
            );
            return Err(ParserError::from_str(
                "PCZT ironwood output recipient mismatch",
            ));
        }

        Ok(())
    }

    fn ironwood_output_memo_display(
        tx_info: &mut TxInfo,
        output: &DecipheredOrchardOutput,
        is_change: bool,
    ) -> Result<Option<TxOutputMemo>, ParserError> {
        if is_change {
            return Ok(None);
        }

        let Some(memo) = output.memo.as_ref() else {
            return Ok(None);
        };

        memo_display(&mut tx_info.retained_memo_bytes, memo)
    }

    fn push_deciphered_ironwood_output(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        output: DecipheredOrchardOutput,
        network: NetworkType,
        is_change: bool,
        retention: &mut common::OutputRetention,
    ) -> Result<(), ParserError> {
        let user_address = self.current_action.output_user_address.as_ref();
        // Change is hidden from the review, so an address declared for it would never be shown.
        if is_change && user_address.is_some() {
            return Err(refused_user_address());
        }

        // Transparent outputs parse first, so the flag can only be a transparent change.
        if is_change && ctx.tx_info.is_change_found {
            return Err(ParserError::from_str(
                "Transparent and shielded change outputs detected",
            ));
        }

        // Claimed before the address is encoded, since the budgets bound that allocation.
        claim_retained_shielded_output(ctx.tx_info)?;
        retention.claimed = true;
        if !is_change {
            claim_displayed_shielded_output(ctx.tx_info)?;
        } else {
            // Kept off the review, so it has to be bound to the account being spent. The path is
            // the one the host declared for this action, which is also what selected the internal
            // IVK that classified the output as change.
            let path = self
                .current_action
                .path
                .as_ref()
                .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
            record_hidden_shielded_change_account(ctx.tx_info, path)?;
        }

        ctx.tx_info
            .outputs
            .try_reserve(1)
            .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
        // Ironwood reuses the Orchard UA receiver typecode (0x03) — ZIP 229 defines no
        // distinct typecode for Ironwood; addresses are encoded identically to Orchard receivers.
        let (address, address_kind) = match user_address {
            Some(receivers) => (
                user_unified_address(
                    receivers,
                    UserReceiver::Orchard(output.raw_address),
                    network,
                )?,
                OutputAddressKind::UserEntered,
            ),
            None => {
                let address = UnifiedAddress::try_from_items(
                    Revision::R0,
                    alloc::vec![Uitem::Data(Receiver::Orchard(output.raw_address))],
                )
                .map(|address| address.encode(&network))
                // No fallback string: a recipient the user cannot check against their own
                // wallet is worse than refusing to sign.
                .map_err(|_| ParserError::from_str("Cannot encode PCZT ironwood output address"))?;
                let kind = if is_change {
                    OutputAddressKind::Owned
                } else {
                    OutputAddressKind::ShieldedReceiverOnly
                };
                (address, kind)
            }
        };
        let memo = Self::ironwood_output_memo_display(ctx.tx_info, &output, is_change)?;

        debug!(
            "PCZT ironwood output address: {}, amount: {}, change: {}",
            address, output.value, is_change
        );

        ctx.tx_info.outputs.push(TxOutput {
            amount: output.value,
            address,
            is_change,
            memo,
            pool: TxPool::Orchard,
            own_account: None,
            address_kind,
        });
        retention.pushed = true;

        Ok(())
    }

    #[inline(never)]
    fn verify_current_ironwood_cv_net(&self) -> Result<(), ParserError> {
        let Some(rcv_bytes) = self.current_action.rcv else {
            return Err(ParserError::from_str("Missing PCZT ironwood rcv"));
        };

        let value_net = i128::from(self.current_action.spend_value)
            - i128::from(self.current_action.output_value);
        let value_net = i64::try_from(value_net)
            .map_err(|_| ParserError::from_str("PCZT ironwood cv_net value out of range"))?;
        let expected_cv_net = ledger_zcash_crypto::orchard_value_commitment_bytes(
            value_net, &rcv_bytes,
        )
        .map_err(|err| match err {
            ledger_zcash_crypto::Error::MalformedPallasScalar => {
                ParserError::from_str("Bad PCZT ironwood rcv")
            }
            _ => ParserError::from_sw(AppSW::TechnicalProblem),
        })?;

        if expected_cv_net != self.current_action.cv_net {
            debug!(
                "PCZT ironwood cv_net mismatch: expected {}, actual {}",
                HexSlice(&expected_cv_net),
                HexSlice(&self.current_action.cv_net)
            );
            return Err(ParserError::from_str("PCZT ironwood cv_net mismatch"));
        }

        Ok(())
    }

    // ZIP 326 output actions spend a zero-value note belonging to the account.
    // Check the key, receiver and nullifier before counting one for signing.
    #[inline(never)]
    fn check_ironwood_output_spend(&self, ctx: &mut PcztParserCtx<'_>) -> Result<(), ParserError> {
        let ask = self
            .orchard_validation_key
            .as_ref()
            .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
        self.verify_current_ironwood_rk(ask)?;
        self.verify_current_ironwood_spend_nullifier(ctx)
    }

    #[inline(never)]
    fn verify_current_ironwood_spend_nullifier(
        &self,
        ctx: &mut PcztParserCtx<'_>,
    ) -> Result<(), ParserError> {
        let fvk = self
            .orchard_fvk
            .as_ref()
            .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
        let keys = ctx
            .tx_info
            .orchard_decipher_keys
            .as_mut()
            .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
        let recipient = self.validated_spend_recipient(fvk, keys)?.ok_or_else(|| {
            ParserError::from_str("PCZT ironwood spend does not belong to signing key")
        })?;

        let fvk_bytes = zeroize::Zeroizing::new(fvk.to_bytes());
        let nk: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
            fvk_bytes[32..64]
                .try_into()
                .map_err(|_| ParserError::from_sw(AppSW::TechnicalProblem))?,
        );
        let expected_nullifier = ledger_zcash_crypto::orchard::spend_nullifier_v3_for_recipient(
            &nk,
            &recipient,
            self.current_action.spend_value,
            &self.current_action.spend_rho,
            &self.current_action.spend_rseed,
        )
        .map_err(|err| match err {
            ledger_zcash_crypto::Error::MalformedPallasBase => {
                ParserError::from_str("Bad PCZT ironwood spend rho")
            }
            ledger_zcash_crypto::Error::MalformedPallasPoint
            | ledger_zcash_crypto::Error::InvalidDiversifyHashPoint => {
                ParserError::from_str("Bad PCZT ironwood spend recipient")
            }
            ledger_zcash_crypto::Error::InvalidKeyDiscarded => {
                ParserError::from_str("Bad PCZT ironwood spend rseed")
            }
            _ => ParserError::from_sw(AppSW::TechnicalProblem),
        })?;

        if expected_nullifier != self.current_action.nullifier {
            debug!(
                "PCZT ironwood nullifier mismatch: expected {}, actual {}",
                HexSlice(&expected_nullifier),
                HexSlice(&self.current_action.nullifier)
            );
            return Err(ParserError::from_str("PCZT ironwood nullifier mismatch"));
        }

        Ok(())
    }

    fn finish_ironwood_value_sum_sign(&mut self, sign_byte: u8) -> Result<(), ParserError> {
        let magnitude = i64::try_from(self.current_action.value_sum_magnitude)
            .map_err(|_| ParserError::from_str("PCZT ironwood value_sum out of range"))?;

        self.ironwood_value_balance = match sign_byte {
            0 => magnitude,
            1 => -magnitude,
            _ => return Err(ParserError::from_str("Bad PCZT ironwood value_sum sign")),
        };

        debug!(
            "PCZT ironwood value balance: {}",
            self.ironwood_value_balance
        );

        let expected_value_balance =
            i128::from(self.ironwood_spend_value_sum) - i128::from(self.ironwood_output_value_sum);
        if expected_value_balance != i128::from(self.ironwood_value_balance) {
            debug!(
                "PCZT ironwood value balance mismatch: spend_sum={}, output_sum={}, value_balance={}",
                self.ironwood_spend_value_sum,
                self.ironwood_output_value_sum,
                self.ironwood_value_balance
            );
            return Err(ParserError::from_str("PCZT ironwood value_sum mismatch"));
        }

        Ok(())
    }

    #[inline(never)]
    fn verify_current_ironwood_rk(&self, ask: &OrchardValidationKey) -> Result<(), ParserError> {
        let alpha = self
            .current_action
            .alpha
            .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
        check_spend_randomizer(&alpha)?;

        let alpha = ledger_zcash_crypto::pallas_scalar_from_repr(alpha)
            .map_err(|_| ParserError::from_str("Bad PCZT ironwood alpha"))?;

        // Compute rk bytes directly, as the Orchard path does: no intermediate
        // curve-point construction, keeping the BN/point footprint low here.
        let expected_rk = ask
            .randomized_verification_key_bytes(&alpha)
            .map_err(|_| ParserError::from_sw(AppSW::TechnicalProblem))?;

        if <[u8; 32]>::from(expected_rk) != self.current_action.rk {
            return Err(ParserError::from_str(
                "PCZT ironwood rk does not match alpha and signing key",
            ));
        }

        Ok(())
    }

    #[inline(never)]
    fn finish_ironwood_anchor(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        anchor: &[u8; 32],
    ) -> Result<(), ParserError> {
        debug!("PCZT ironwood anchor: {}", HexSlice(anchor));

        let ironwood_compact_digest = finalize_and_log_hash(
            &mut ctx.hashers.tx_compact_hasher,
            "PCZT ironwood compact digest",
        )?;
        let ironwood_memo_digest =
            finalize_and_log_hash(&mut ctx.hashers.tx_memo_hasher, "PCZT ironwood memo digest")?;
        let ironwood_non_compact_digest = finalize_and_log_hash(
            &mut ctx.hashers.tx_non_compact_hasher,
            "PCZT ironwood non compact digest",
        )?;

        ok!(ctx.hashers.ironwood_hasher.update(&ironwood_compact_digest));
        ok!(ctx.hashers.ironwood_hasher.update(&ironwood_memo_digest));
        ok!(ctx
            .hashers
            .ironwood_hasher
            .update(&ironwood_non_compact_digest));

        ok!(ctx
            .hashers
            .ironwood_hasher
            .update(&[self.current_action.flags]));
        // ZIP 248 commits to the balance in the delta map alone.
        if !ctx.tx_info.is_v7 {
            ok!(ctx
                .hashers
                .ironwood_hasher
                .update(&self.ironwood_value_balance.to_le_bytes()));
        }
        // Anchor goes to the authorizing-data digest only — never included in the sighash.
        ok!(ctx
            .hashers
            .ironwood_hasher
            .finalize(&mut ctx.tx_info.ironwood_digest));

        debug!(
            "PCZT ironwood digest: {}",
            HexSlice(&ctx.tx_info.ironwood_digest)
        );

        self.finalize_ironwood_actions(ctx)
    }

    pub(super) fn parse_ironwood_zip32_derivation(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let derivation_len = {
            let derivation = reader.remaining_slice();
            if derivation.is_empty() {
                return Err(ParserError::from_str(
                    "Missing PCZT ironwood zip32 derivation bytes",
                ));
            }

            let derivation_len = derivation.len();
            self.finish_ironwood_zip32_derivation(ctx, derivation)?;
            derivation_len
        };
        ok!(reader.advance(derivation_len));

        if reader.remaining_len() != 0 {
            return Err(ParserError::from_str(
                "Unexpected data after PCZT ironwood zip32 derivation",
            ));
        }

        Ok(())
    }

    #[inline(never)]
    fn finish_ironwood_zip32_derivation(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        derivation: &[u8],
    ) -> Result<(), ParserError> {
        let path =
            Bip32Path::try_from(derivation.get(ZIP32_SEED_FINGERPRINT_SIZE..).unwrap_or(&[]))
                .map_err(|_| ParserError::from_str("Bad PCZT ironwood zip32 derivation path"))?;
        let seed_fingerprint = &derivation[..ZIP32_SEED_FINGERPRINT_SIZE];

        if !check_bip44_compliance(&path, Bip44CheckMode::Zip32Only) {
            return Err(ParserError::from_str(
                "PCZT ironwood signing path not compliant",
            ));
        }

        debug!(
            "PCZT ironwood action #{} zip32 seed fingerprint: {}",
            self.ironwood_action_parsed_count,
            HexSlice(seed_fingerprint)
        );
        debug!(
            "PCZT ironwood action #{} signing path: {:?}",
            self.ironwood_action_parsed_count, path
        );

        self.prepare_shielded_account_keys(ctx, &path)?;
        if self.current_action.spend_value != 0 {
            let ask = self
                .orchard_validation_key
                .as_ref()
                .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
            self.verify_current_ironwood_rk(ask)?;
        }
        debug!(
            "PCZT ironwood action #{} decipher keys prepared",
            self.ironwood_action_parsed_count
        );

        self.current_action.path = Some(path);
        self.state = PcztParserState::WaitIronwoodOutput;

        Ok(())
    }

    pub fn ensure_signature_digest_for_ironwood(
        &mut self,
        tx_info: &mut TxInfo,
        action_index: usize,
    ) -> Result<(), ParserError> {
        if !self.is_finished() {
            return Err(ParserError::from_sw(AppSW::BadState));
        }

        let action = self
            .ironwood_signing_records
            .get(action_index)
            .ok_or_else(|| ParserError::from_str("Bad PCZT ironwood action index"))?;

        if action.signed {
            return Err(ParserError::from_str("PCZT ironwood action already signed"));
        }

        // A dummy padding spend is parsed without its rk and nullifier checks and is
        // already self-signed host-side, so signing it would authorize an unverified
        // spend side and overshoot the expected signature count. Enforce the host's
        // contract to skip dummy indices rather than trust it.
        if action.signer != ActionSigner::Device {
            return Err(ParserError::from_str(
                "PCZT ironwood dummy spend must not be signed by the device",
            ));
        }

        if tx_info.is_v7 {
            compute_v7_shielded_signature_digest(
                tx_info,
                &self.pq_spent_outputs_digest()?,
                V7_BUNDLE_IRONWOOD,
                action_index,
            )?;
        } else if let Some(signature_digest) = self.ironwood_signature_digest {
            tx_info.signature_digest = signature_digest;
        } else {
            compute_shielded_signature_digest(
                tx_info,
                self.transparent_input_count,
                self.transparent_output_count,
            )?;
            self.ironwood_signature_digest = Some(tx_info.signature_digest);
        }

        debug!(
            "Computed PCZT shielded signature digest for Ironwood action #{} signing: {}",
            action_index,
            HexSlice(&tx_info.signature_digest)
        );

        Ok(())
    }

    pub fn ironwood_action_signing_data(
        &self,
        action_index: usize,
    ) -> Result<(&Bip32Path, [u8; 32]), ParserError> {
        if !self.is_ready_to_sign() {
            return Err(ParserError::from_sw(AppSW::BadState));
        }

        let action = self
            .ironwood_signing_records
            .get(action_index)
            .ok_or_else(|| ParserError::from_str("Bad PCZT ironwood action index"))?;

        Ok((&action.path, action.alpha))
    }

    pub fn ironwood_signature_count(&self) -> usize {
        self.ironwood_signing_records
            .iter()
            .filter(|action| action.signer == ActionSigner::Device)
            .count()
    }

    pub fn mark_ironwood_action_signed(
        &mut self,
        action_index: usize,
    ) -> Result<usize, ParserError> {
        let action = self
            .ironwood_signing_records
            .get_mut(action_index)
            .ok_or_else(|| ParserError::from_str("Bad PCZT ironwood action index"))?;

        if action.signed {
            return Err(ParserError::from_str("PCZT ironwood action already signed"));
        }

        action.signed = true;
        action.alpha = [0u8; 32];

        self.ironwood_signed_action_count = self.ironwood_signed_action_count.saturating_add(1);

        // Both pools sign with the same account spending key, so it may only be
        // zeroized once neither of them has a signature left to produce.
        if self.are_orchard_signatures_done() && self.are_ironwood_signatures_done() {
            self.clear_orchard_spending_key();
        }

        Ok(self.ironwood_signed_action_count)
    }

    pub fn are_ironwood_signatures_done(&self) -> bool {
        !self.has_ironwood_bundle
            || self.ironwood_signed_action_count >= self.ironwood_signature_count()
    }

    fn finalize_ironwood_actions(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
    ) -> Result<(), ParserError> {
        debug!("PCZT ironwood actions hashing done");

        self.state = PcztParserState::IronwoodActionsDone;
        if !ctx.tx_info.is_v7 {
            self.review_outputs(ctx)?;
        }

        // V6 defers the Orchard review here, so this is the last parse step: both
        // real-spend counts are final. When no signature will follow (every spend
        // is dummy padding) `mark_*_action_signed` never runs, so release the
        // cached account spending key now instead of keeping it for the session.
        if self.are_orchard_signatures_done() && self.are_ironwood_signatures_done() {
            self.clear_orchard_spending_key();
        }

        Ok(())
    }
}
