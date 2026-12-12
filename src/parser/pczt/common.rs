use super::*;

/// What a recognized output has already held when its recognition stops: its retained-output
/// slot, then its hidden or displayed entry. A refused output completes the rest, so that it
/// holds exactly what change holds, never a slot twice.
#[derive(Default)]
pub(super) struct OutputRetention {
    pub(super) claimed: bool,
    pub(super) pushed: bool,
}

impl PcztParser {
    // The trailer covers all actions, including earlier ones and change with a dummy spend.
    pub(super) fn check_v7_flags(
        &mut self,
        flags: &::orchard::bundle::Flags,
        spent: u64,
        paid: u64,
    ) -> Result<(), ParserError> {
        if (spent != 0 && !flags.spends_enabled()) || (paid != 0 && !flags.outputs_enabled()) {
            return Err(ParserError::from_str("Value on disabled shielded side"));
        }
        self.v7_shielded_spends_enabled |= flags.spends_enabled();
        self.v7_shielded_outputs_enabled |= flags.outputs_enabled();
        Ok(())
    }

    /// Reuses account material only after checking the complete cached path. The validation key is
    /// derived on the first account spend and wiped before review. Each signed action checks rk.
    pub(super) fn prepare_shielded_account_keys(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        path: &Bip32Path,
    ) -> Result<(), ParserError> {
        let need_fvk = self.orchard_fvk.is_none();
        let need_validation_key =
            self.current_action.spend_value != 0 && self.orchard_validation_key.is_none();
        // This must run on cache hits too: a different account must fail closed.
        let sk = self
            .orchard_spending_key(path)
            .map_err(ParserError::from_sw)?;

        let (fvk, validation_key) = match (need_fvk, need_validation_key) {
            (true, true) => {
                let (fvk, ask) =
                    derive_orchard_fvk_and_ask_from_sk(sk).map_err(ParserError::from_sw)?;
                (Some(fvk), Some(ask.ledger_validation_key()))
            }
            (true, false) => (
                Some(derive_orchard_fvk_from_sk(sk).map_err(ParserError::from_sw)?),
                None,
            ),
            (false, true) => (
                None,
                Some(
                    derive_orchard_ask_from_sk(sk)
                        .map_err(ParserError::from_sw)?
                        .ledger_validation_key(),
                ),
            ),
            (false, false) => (None, None),
        };

        if let Some(fvk) = fvk {
            ctx.tx_info.orchard_decipher_keys = Some(
                OrchardDecipherKeys::from_fvk(&fvk, ZCASH_NETWORK).map_err(ParserError::from_sw)?,
            );
            self.orchard_fvk = Some(RetainedOrchardFvk::new(fvk));
        }
        if validation_key.is_some() {
            self.orchard_validation_key = validation_key;
        }

        if ctx.tx_info.orchard_decipher_keys.is_none() {
            return Err(ParserError::from_sw(AppSW::BadState));
        }
        Ok(())
    }

    // The spend header alone cannot distinguish padding from a ZIP 326 output action.
    // Derive lazily if a restricted output precedes the first nonzero spend.
    pub(super) fn prepare_output_spend_key(&mut self) -> Result<(), ParserError> {
        if self.orchard_validation_key.is_none() {
            let sk = self
                .orchard_spending_key
                .as_ref()
                .ok_or_else(|| ParserError::from_sw(AppSW::BadState))?;
            self.orchard_validation_key = Some(
                derive_orchard_ask_from_sk(sk)
                    .map_err(ParserError::from_sw)?
                    .ledger_validation_key(),
            );
        }
        Ok(())
    }

    /// Returns recipient material only after matching a key from the checked account.
    pub(super) fn validated_spend_recipient(
        &self,
        fvk: &OrchardFvk,
        keys: &mut OrchardDecipherKeys,
    ) -> Result<Option<ledger_zcash_crypto::orchard::ValidatedRecipient>, ParserError> {
        let mut diversifier = [0u8; 11];
        diversifier.copy_from_slice(&self.current_action.spend_recipient[..11]);
        let mut claimed_pk_d = [0u8; 32];
        claimed_pk_d.copy_from_slice(&self.current_action.spend_recipient[11..]);
        let base = ledger_zcash_crypto::DiversifiedBase::derive(&diversifier)
            .map_err(|_| ParserError::from_str("Bad PCZT spend recipient"))?;
        for scope in [OrchardScope::External, OrchardScope::Internal] {
            let ivk = keys
                .incoming_viewing_key(fvk, scope)
                .map_err(ParserError::from_sw)?;
            if let Some(recipient) = ledger_zcash_crypto::orchard::ValidatedRecipient::from_ivk(
                ivk,
                &base,
                &claimed_pk_d,
            )
            .map_err(|_| ParserError::from_sw(AppSW::TechnicalProblem))?
            {
                return Ok(Some(recipient));
            }
        }
        Ok(None)
    }

    pub(super) fn parse_pczt_header(
        &mut self,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let mut magic = [0u8; 4];
        ok!(reader.read_exact(&mut magic));

        if &magic != MAGIC_BYTES {
            return Err(ParserError::from_str("Bad PCZT magic bytes"));
        }

        let version = ok!(reader.read_u32_le());
        if version != PCZT_VERSION_1 && version != PCZT_VERSION_2 && version != PCZT_VERSION_3 {
            return Err(ParserError::from_str("Unsupported PCZT version"));
        }
        self.pczt_version = version;

        debug!("PCZT header: magic {:?}, version {}", magic, version);

        Ok(())
    }

    pub(super) fn parse_global(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let tx_version_raw = ok!(reader.read_u32_le());
        let version_group_id = ok!(reader.read_u32_le());
        let branch_id_raw = ok!(reader.read_u32_le());

        let is_v5 = tx_version_raw == V5_TX_VERSION && version_group_id == V5_VERSION_GROUP_ID;
        let is_v6 = tx_version_raw == V6_TX_VERSION && version_group_id == V6_VERSION_GROUP_ID;
        let is_v7 = tx_version_raw == V7_TX_VERSION && version_group_id == V7_VERSION_GROUP_ID;

        if !is_v5 && !is_v6 && !is_v7 {
            return Err(ParserError::from_str(
                "Unsupported PCZT transaction version",
            ));
        }

        let consensus_branch_id = ok!(BranchId::try_from(branch_id_raw));
        // Refuse, before any review, a transaction under a branch that cannot carry its version.
        // `zcash_primitives` has no v7, which NU8 introduces, so it is checked by the branch id.
        let valid_in_branch = if is_v7 {
            consensus_branch_id == BranchId::Nu8
        } else {
            let tx_version = if is_v6 { TxVersion::V6 } else { TxVersion::V5 };
            tx_version.valid_in_branch(consensus_branch_id)
        };
        if !valid_in_branch {
            return Err(ParserError::from_str(
                "PCZT transaction version not valid in its consensus branch",
            ));
        }
        let fallback_lock_time = self.read_optional_u32(reader)?;
        let expiry_height = ok!(reader.read_u32_le());
        let coin_type = ok!(reader.read_u32_le());
        let tx_modifiable = ok!(reader.read_u8());

        if coin_type != ZCASH_BIP44_COIN_TYPE {
            return Err(ParserError::from_str("Unsupported PCZT coin_type"));
        }

        debug!(
            "PCZT global: version {}, version_group_id {:08x}, branch {:?}, fallback_lock_time {:?}, expiry_height {}, coin_type {}, tx_modifiable {:02x}",
            tx_version_raw,
            version_group_id,
            consensus_branch_id,
            fallback_lock_time,
            expiry_height,
            coin_type,
            tx_modifiable
        );

        if is_v5 {
            ctx.tx_info.tx_version = Some(TxVersion::V5);
        }
        ctx.tx_info.branch_id = Some(consensus_branch_id);
        ctx.tx_info.branch_id_raw = branch_id_raw;
        ctx.tx_info.locktime = fallback_lock_time.unwrap_or_default();
        ctx.tx_info.expiry_height = expiry_height;
        ctx.tx_info.is_v6 = is_v6;
        ctx.tx_info.is_v7 = is_v7;

        if is_v5 && self.pczt_version != PCZT_VERSION_1 {
            return Err(ParserError::from_str(
                "PCZT version 1 required for V5 transaction",
            ));
        }
        if is_v6 && self.pczt_version != PCZT_VERSION_2 {
            return Err(ParserError::from_str(
                "PCZT version 2 required for V6 transaction",
            ));
        }
        if is_v7 && self.pczt_version != PCZT_VERSION_3 {
            return Err(ParserError::from_str(
                "PCZT version 3 required for V7 transaction",
            ));
        }

        Ok(())
    }

    pub(super) fn read_optional_u32(
        &mut self,
        reader: &mut ByteReader<'_>,
    ) -> Result<Option<u32>, ParserError> {
        match ok!(reader.read_u8()) {
            0 => Ok(None),
            1 => Ok(Some(ok!(reader.read_u32_le()))),
            _ => Err(ParserError::from_str("Bad PCZT Option<u32> tag")),
        }
    }

    /// Keeps the parse going past a refused shielded output. Whether an output decrypts under the
    /// account's keys must not reach the host before the user acts, so the refusal is raised by
    /// `review_outputs` instead of this action's status word.
    pub(super) fn defer_output_refusal(&mut self, recognized: Result<(), ParserError>) {
        if let Err(err) = recognized {
            debug!(
                "PCZT shielded output refused, deferred to the review: {:?}",
                err
            );
            self.output_refused = true;
        }
    }

    /// Runs the recognition steps `work` has not run yet, on the current output's fields, so that
    /// every output that reaches this point has cost a full recognition.
    pub(super) fn complete_output_recognition(
        &self,
        keys: &OrchardDecipherKeys,
        work: &mut RecognitionWork,
        note_version: u8,
        enc_ciphertext: &[u8],
    ) {
        let rseed = self
            .current_action
            .output_rseed
            .unwrap_or(self.current_action.nullifier);
        ledger_zcash_crypto::orchard::complete_recognition_work(
            work,
            &keys.internal_ivk,
            &self.current_action.output_recipient,
            self.current_action.output_value,
            &self.current_action.nullifier,
            &rseed,
            note_version,
            enc_ciphertext,
            &self.current_action.ephemeral_key,
        );
    }

    /// Finishes, for a refused output, what recognizing it would have done: the recognition steps
    /// `work` has not run, then, unless the output already holds it, the change it would have been:
    /// its retained-output claim and a hidden entry with its encoded address. Without it the
    /// action answers sooner, and the transaction holds less, when the output is not the
    /// account's or opened under its keys and then failed a check, and the host learns from time
    /// or memory what the deferred refusal hides from the status word. The entry is never read:
    /// a refused output refuses the transaction where its review would start. Honest
    /// transactions refuse no output, so they never pay for it.
    #[inline(never)]
    pub(super) fn pad_refused_output_recognition(
        &self,
        ctx: &mut PcztParserCtx<'_>,
        work: &mut RecognitionWork,
        retention: &OutputRetention,
        note_version: u8,
        enc_ciphertext: &[u8],
    ) {
        let Some(keys) = ctx.tx_info.orchard_decipher_keys.as_ref() else {
            return;
        };
        let network = keys.network;
        self.complete_output_recognition(keys, work, note_version, enc_ciphertext);
        if retention.pushed
            || (!retention.claimed && claim_retained_shielded_output(ctx.tx_info).is_err())
            || ctx.tx_info.outputs.try_reserve(1).is_err()
        {
            return;
        }
        let Ok(address) = UnifiedAddress::try_from_items(
            Revision::R0,
            alloc::vec![Uitem::Data(Receiver::Orchard(
                self.current_action.output_recipient
            ))],
        )
        .map(|address| address.encode(&network)) else {
            return;
        };
        ctx.tx_info.outputs.push(TxOutput {
            amount: self.current_action.output_value,
            address,
            is_change: true,
            memo: None,
            pool: TxPool::Orchard,
            own_account: None,
            address_kind: OutputAddressKind::Owned,
        });
    }

    pub(super) fn transaction_fee(&self, tx: &TxInfo) -> Result<u64, ParserError> {
        let net = i128::from(tx.total_amount) - i128::from(self.total_output_amount)
            + i128::from(self.orchard_value_balance)
            + i128::from(self.ironwood_value_balance);
        let fee =
            u64::try_from(net).map_err(|_| ParserError::from_str("PCZT fee value out of range"))?;
        if tx.is_v7 {
            // ZIP 2002 limits the explicit fee to MAX_MONEY.
            ok!(Zatoshis::from_u64(fee));
        }
        Ok(fee)
    }

    pub(super) fn review_outputs(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
    ) -> Result<(), ParserError> {
        // The checks that do not depend on the account's keys come first: answered after the
        // refusal branch, they would only ever answer a transaction whose outputs were recognized.
        if ctx.tx_info.outputs.is_empty() {
            return Err(ParserError::from_str(
                "No PCZT outputs to display (no transparent outputs, and no Orchard outputs could be decrypted)",
            ));
        }

        let fees = self.transaction_fee(ctx.tx_info)?;
        debug!(
            "PCZT fees: {}, transparent_input_total={}, transparent_output_total={}, orchard_value_balance={}, ironwood_value_balance={}",
            fees,
            ctx.tx_info.total_amount,
            self.total_output_amount,
            self.orchard_value_balance,
            self.ironwood_value_balance
        );

        if self.output_refused {
            return self.refuse_reviewed_outputs(ctx);
        }

        // Ironwood is a shielded pool; any Ironwood spend must set the from_private flag.
        let spent_from_private =
            self.orchard_spend_value_sum > 0 || self.ironwood_spend_value_sum > 0;
        // Not in swap mode, for the reason given below; a swap refuses shielded actions anyway.
        if spent_from_private && ctx.swap_params.is_none() {
            reveal_transparent_change(ctx.tx_info).map_err(ParserError::from_sw)?;
        }

        // An output to another seed account is not change: it is shown and the change stays hidden.
        // In the case of internal transfers between pools (for example, transparent -> Orchard or Orchard -> transparent),
        // we have to display the internal outputs on the clear-sign screen.
        // Not in swap mode: there is no screen to reveal anything on, and clearing `is_change`
        // would make `check_swap_params` see several external outputs where the transaction has one.
        let has_external_output = ctx.tx_info.outputs.iter().any(|output| !output.is_change);
        let reveal_self_outputs = !has_external_output && ctx.swap_params.is_none();
        if reveal_self_outputs {
            // Revealed change notes are displayed, so they must fit the display bound. Whether
            // every output is change depends on the account's keys, so the refusal is answered
            // like a refused output rather than with its own status word.
            if ctx.tx_info.retained_shielded_outputs > MAX_PCZT_SHIELDED_DISPLAYED_OUTPUTS_NUMBER {
                error!("Too many shielded outputs to reveal on the review");
                return self.refuse_reviewed_outputs(ctx);
            }
            debug!("PCZT has no external outputs; displaying self-transfer output");
            // PCZT does not read tx_info.outputs after review; this only affects the review.
            reveal_self_transfer_outputs(ctx.tx_info).map_err(ParserError::from_sw)?;
        }

        let spent_from_public = self.transparent_input_count > 0 || self.pq_input_count > 0;
        let transfer_type =
            TransferType::classify(spent_from_public, spent_from_private, &ctx.tx_info.outputs);
        // No validation remains: wipe every IVK and the OVK before the review wait.
        self.orchard_fvk = None;
        self.orchard_validation_key = None;
        ctx.tx_info.orchard_decipher_keys = None;
        discard_own_account_keys(ctx.tx_info);
        // Review allocations are temporary, but the inputs and outputs stay live for signing.
        // Refuse here if even a single PQ signature cannot be started after approval.
        if self.pq_input_count > 0 && !crate::bonsai::signing_fits() {
            return self.refuse_reviewed_outputs(ctx);
        }
        // Swap mode substitutes validation for review, exactly as the legacy path does: the user
        // already approved the operation in the Exchange app, which drives this flow without
        // interaction, so prompting here would both stall it and ask about something the user has
        // already seen. The cross-check is what makes that safe — it refuses any transaction that
        // does not match what Exchange asked for.
        if let Some(swap_params) = ctx.swap_params {
            ok!(crate::swap::check_swap_params(
                swap_params,
                &ctx.tx_info.outputs,
                fees
            ));
        } else {
            match ui_display_tx(
                ctx.comm,
                &ctx.tx_info.outputs,
                fees,
                transfer_type,
                ctx.tx_info.locktime,
                ctx.tx_info.expiry_height,
                ctx.tx_info.is_v7,
            ) {
                Ok(true) => {}
                Ok(false) => return Err(ParserError::user()),
                // A review that cannot be drawn is refused like a refused output: answered
                // before any screen, it would tell the host the outputs were all recognized.
                Err(sw) => {
                    error!("PCZT review could not be drawn: {:?}", sw);
                    return self.refuse_reviewed_outputs(ctx);
                }
            }
        }

        self.outputs_reviewed = true;

        Ok(())
    }

    /// Ends a transaction holding a refused output where its review would start. The screen
    /// blocks like the review, and its refusal answers `Deny` like a rejected review, so before
    /// and after the user's answer the host sees what an unrelated transaction would draw.
    fn refuse_reviewed_outputs(&mut self, ctx: &mut PcztParserCtx<'_>) -> Result<(), ParserError> {
        self.orchard_fvk = None;
        self.orchard_validation_key = None;
        ctx.tx_info.orchard_decipher_keys = None;
        discard_own_account_keys(ctx.tx_info);
        self.clear_orchard_spending_key();
        // Exchange drives the flow without interaction, after the user approved the swap there.
        if ctx.swap_params.is_none() {
            ui_show_refused_output(ctx.comm);
        }
        Err(ParserError::user())
    }
}
