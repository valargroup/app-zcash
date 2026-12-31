//! Post-quantum inputs of a ZIP 248 v7 transaction: coins held by this device's Bonsai keys.
//!
//! Each input names its key and carries the key's public key with the tag the device returned when
//! it set the key up. A good tag shows this device made that public key, so the device trusts its
//! root without repeating the setup. The spent coin must commit to that key's script, so every PQ
//! input the device accepts is one of its own coins. The coin's value enters the fee, and every v7
//! signature, including a shielded one, commits to every spent coin through S.4b, so a host that lies about one
//! only gets signatures the network refuses.

use super::pq::{PQ_FORMAT_0, PQ_OUTPUT_SIZE, PQ_SCHEME_BONSAI, PUBLIC_KEY_SIZE, read_pq_key};
use super::*;
use crate::consts::MAX_PCZT_PQ_INPUTS_NUMBER;
use crate::parser::compute::compute_v7_pq_signature_digest;
use crate::parser::personalization::{
    ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION, ZCASH_PQ_SPENT_OUTPUTS_HASH_PERSONALIZATION,
};

/// A PQ input as the device signs it, once its public key's tag and its coin have been checked.
pub(super) struct PcztPqInput {
    prevout: [u8; PREVOUT_SIZE],
    sequence: u32,
    value: [u8; 8],
    account: u32,
    index: u32,
    public_key: [u8; PUBLIC_KEY_SIZE],
}

/// What a PQ signature needs: the key, its authenticated public key and the digest it signs.
pub struct PqSigningRequest {
    pub account: u32,
    pub index: u32,
    pub public_key: [u8; PUBLIC_KEY_SIZE],
    pub digest: [u8; 32],
}

impl PcztPqInput {
    // Parsing checks both fixed bytes and the commitment against the authenticated key.
    // Reconstruct them for this input's signature instead of retaining them for every coin.
    fn coin(&self) -> Result<[u8; PQ_OUTPUT_SIZE], ParserError> {
        let mut coin = [0; PQ_OUTPUT_SIZE];
        coin[..8].copy_from_slice(&self.value);
        coin[8] = PQ_FORMAT_0;
        coin[9] = PQ_SCHEME_BONSAI;
        coin[10..].copy_from_slice(&super::pq::single_key_commitment(&self.public_key)?);
        Ok(coin)
    }
}

impl PcztParser {
    /// Both sides accept only format 0 with Bonsai, and setup authenticates external keys only.
    /// ZIP 333's initial restrictions require spending this exact receiver at key index zero.
    pub(super) fn pq_change_account(
        &self,
        commitment: &[u8; 32],
    ) -> Result<Option<u32>, ParserError> {
        for input in &self.pq_inputs {
            if input.index == 0
                && super::pq::single_key_commitment(&input.public_key)? == *commitment
            {
                return Ok(Some(input.account));
            }
        }
        Ok(None)
    }

    /// Parses the PQ inputs of a v7 transaction: a compactSize count, then one input per entry,
    /// each whole within one APDU.
    pub fn parse_pq_inputs(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        data: &[u8],
    ) -> Result<(), ParserError> {
        let result = (|| {
            if data.is_empty() {
                return Err(ParserError::from_sw(AppSW::WrongApduLength));
            }
            let mut reader = ByteReader::new(data);
            while reader.remaining_len() > 0 {
                match self.state {
                    PcztParserState::TransparentOutputsDone
                    | PcztParserState::IronwoodActionsDone => {
                        self.parse_pq_inputs_start(ctx, &mut reader)?
                    }
                    PcztParserState::WaitPqInput => self.parse_pq_input(ctx, &mut reader)?,
                    _ => return Err(ParserError::from_sw(AppSW::BadState)),
                }
            }
            Ok(())
        })();

        self.reset_on_error(result)
    }

    /// Count completed signatures, regardless of the order in which the host requests them.
    pub fn pq_progress(&self, streaming: bool) -> Option<(u8, u8)> {
        if !self.outputs_reviewed || self.pq_input_count == 0 {
            return None;
        }
        // The bitmap records starts. The current input completes only at its empty terminator.
        let started = self.pq_signed_inputs.count_ones() as u8;
        Some((
            started.saturating_sub(u8::from(streaming)),
            self.pq_input_count as u8,
        ))
    }

    /// Whether every PQ input of a v7 transaction is parsed.
    pub fn is_pq_inputs_finished(&self) -> bool {
        matches!(self.state, PcztParserState::PqInputsDone)
    }

    /// Reads the PQ input count and starts the PQ effects digest with it.
    fn parse_pq_inputs_start(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        if !ctx.tx_info.is_v7 {
            return Err(ParserError::from_str("PQ inputs on a non-V7 transaction"));
        }
        let input_count: usize = ok!(CompactSize::read_t(&mut *reader));
        // A transaction without PQ inputs skips this command.
        if input_count == 0 || input_count > MAX_PCZT_PQ_INPUTS_NUMBER {
            return Err(ParserError::from_str("Bad PCZT PQ input count"));
        }
        if ctx.swap_params.is_some() {
            return Err(ParserError::from_str("PQ inputs in a swap"));
        }
        self.pq_inputs
            .try_reserve_exact(input_count)
            .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
        self.pq_input_count = input_count;

        // Both shielded bundles have finished before PQ inputs start. Reuse their
        // memo hasher for S.4b, which hashes the original coins in order without a count.
        ok!(ctx
            .hashers
            .tx_memo_hasher
            .init_with_perso(ZCASH_PQ_SPENT_OUTPUTS_HASH_PERSONALIZATION));

        let hasher = &mut ctx.hashers.pq_effects_hasher;
        ok!(hasher.init_with_perso(ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION));
        ok!(CompactSize::write(hasher.as_writer(), input_count));
        self.state = PcztParserState::WaitPqInput;
        Ok(())
    }

    /// Reads one PQ input, checks its public key's tag and that its coin pays that key, and adds
    /// it to the PQ effects digest and the input total.
    fn parse_pq_input(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let mut prevout = [0; PREVOUT_SIZE];
        ok!(reader.read_exact(&mut prevout));
        let sequence = ok!(reader.read_u32_le());
        let mut coin = [0; PQ_OUTPUT_SIZE];
        ok!(reader.read_exact(&mut coin));
        if coin[8] != PQ_FORMAT_0 || coin[9] != PQ_SCHEME_BONSAI {
            return Err(ParserError::from_str(
                "Unsupported PQ input format or scheme",
            ));
        }
        let (account, index, public_key) = read_pq_key(reader, &coin[10..])?;
        let value = ok!(Zatoshis::from_u64(u64::from_le_bytes(
            coin[..8].try_into().unwrap()
        )))
        .into_u64();
        ctx.tx_info.total_amount = ctx
            .tx_info
            .total_amount
            .checked_add(value)
            .ok_or_else(|| ParserError::from_str("PCZT input total out of range"))?;
        let hasher = &mut ctx.hashers.pq_effects_hasher;
        ok!(hasher.update(&prevout));
        ok!(hasher.update(&sequence.to_le_bytes()));
        debug!(
            "PCZT PQ input #{}: {} from key {}/{}",
            self.pq_inputs.len(),
            value,
            account,
            index
        );
        ok!(ctx.hashers.tx_memo_hasher.update(&coin));
        self.pq_inputs.push(PcztPqInput {
            prevout,
            sequence,
            value: value.to_le_bytes(),
            account,
            index,
            public_key,
        });

        if self.pq_inputs.len() == self.pq_input_count {
            let mut digest = [0; 32];
            ok!(ctx.hashers.tx_memo_hasher.finalize(&mut digest));
            self.pq_spent_digest = Some(digest);
            self.state = PcztParserState::PqInputsDone;
        }
        Ok(())
    }

    /// S.4b hashes the spent coins in PQ input order, without a count.
    pub(super) fn pq_spent_outputs_digest(&self) -> Result<[u8; 32], ParserError> {
        if self.pq_input_count != 0 {
            return self
                .pq_spent_digest
                .ok_or_else(|| ParserError::from_sw(AppSW::BadState));
        }
        // Without PQ inputs the host skips the input command entirely.
        let mut digest = [0u8; 32];
        let mut hasher = Blake2b_256::default();
        ok!(hasher.init_with_perso(ZCASH_PQ_SPENT_OUTPUTS_HASH_PERSONALIZATION));
        ok!(hasher.finalize(&mut digest));
        Ok(digest)
    }

    /// Records that PQ input `index`'s signature has started.
    pub fn note_pq_signed(&mut self, index: usize) {
        // The signing request checked this index against the bounded input list.
        self.pq_signed_inputs |= 1 << index;
    }

    /// Whether every PQ input's signature has started.
    pub fn are_pq_signatures_done(&self) -> bool {
        self.pq_signed_inputs.count_ones() as usize == self.pq_inputs.len()
    }

    /// The key, public key and ZIP 248 digest of PQ input `index`, once the transaction has been
    /// reviewed and approved.
    pub fn pq_signing_request(
        &self,
        tx_info: &TxInfo,
        index: usize,
    ) -> Result<PqSigningRequest, AppSW> {
        if !self.is_finished() {
            return Err(AppSW::BadState);
        }
        let input = self.pq_inputs.get(index).ok_or(AppSW::IncorrectData)?;
        if self.pq_signed_inputs & (1 << index) != 0 {
            return Err(AppSW::BadState);
        }
        let pq_spent_outputs_digest = self
            .pq_spent_outputs_digest()
            .map_err(|_| AppSW::TechnicalProblem)?;
        let digest = compute_v7_pq_signature_digest(
            tx_info,
            &pq_spent_outputs_digest,
            &input.prevout,
            &input.coin().map_err(|_| AppSW::TechnicalProblem)?,
            input.sequence,
            index,
        )
        .map_err(|_| AppSW::TechnicalProblem)?;
        Ok(PqSigningRequest {
            account: input.account,
            index: input.index,
            public_key: input.public_key,
            digest,
        })
    }
}
