//! Post-quantum inputs of a ZIP 248 v7 transaction: coins held by this device's Bonsai keys.
//! Testnet builds only, like the keys.
//!
//! Each input names its key and carries the key's public key with the tag the device returned when
//! it set the key up. A good tag shows this device made that public key, so the device trusts its
//! root without repeating the setup. The spent coin must commit to that key's script, so every PQ
//! input the device accepts is one of its own coins. The coin's value enters the fee, and every v7
//! signature, legacy or PQ, commits to every spent coin through S.4b, so a host that lies about one
//! only gets signatures the network refuses.

use super::*;
use crate::bonsai::{self, TAG_BYTES};
use crate::consts::MAX_PCZT_PQ_INPUTS_NUMBER;
use crate::parser::compute::{compute_v7_pq_signature_digest, compute_v7_pq_spent_outputs_digest};
use crate::parser::personalization::{
    ZCASH_PQ_COMMITMENT_PERSONALIZATION, ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION,
};
use ledger_device_sdk::hash::blake2::Blake2b_256;

use super::pq::{PQ_FORMAT_0, PQ_OUTPUT_SIZE, PQ_SCHEME_BONSAI};

/// `OP_CHECKBONSAISIG`, which ends a single-key Bonsai script.
const OP_CHECKBONSAISIG: u8 = 0xba;
const PUBLIC_KEY_SIZE: usize = 2 * bonsai::N;
/// Outpoint, sequence, spent coin, account, key index, public key and tag.
const PQ_INPUT_SIZE: usize =
    PREVOUT_SIZE + 4 + PQ_OUTPUT_SIZE + 4 + 4 + PUBLIC_KEY_SIZE + TAG_BYTES;

/// A PQ input as the device signs it, once its public key's tag and its coin have been checked.
pub(super) struct PcztPqInput {
    prevout: [u8; PREVOUT_SIZE],
    sequence: u32,
    /// The spent coin as v7 encodes it: value, format, scheme and commitment.
    coin: [u8; PQ_OUTPUT_SIZE],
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

impl PcztParser {
    /// Parses the PQ inputs of a v7 transaction: a compactSize count, then one input per entry,
    /// each whole within one APDU.
    pub fn parse_pq_inputs(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        data: &[u8],
    ) -> Result<(), ParserError> {
        let result = (|| {
            let mut reader = ByteReader::new(data);
            while reader.remaining_len() > 0 {
                match self.state {
                    PcztParserState::TransparentOutputsDone => {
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
        let mut bytes = [0u8; PQ_INPUT_SIZE];
        ok!(reader.read_exact(&mut bytes));
        let (prevout, rest) = bytes.split_at(PREVOUT_SIZE);
        let (sequence, rest) = rest.split_at(4);
        let (coin, rest) = rest.split_at(PQ_OUTPUT_SIZE);
        let (account, rest) = rest.split_at(4);
        let (index, rest) = rest.split_at(4);
        let (public_key, tag) = rest.split_at(PUBLIC_KEY_SIZE);
        let input = PcztPqInput {
            prevout: prevout.try_into().unwrap(),
            sequence: u32::from_le_bytes(sequence.try_into().unwrap()),
            coin: coin.try_into().unwrap(),
            account: u32::from_be_bytes(account.try_into().unwrap()),
            index: u32::from_be_bytes(index.try_into().unwrap()),
            public_key: public_key.try_into().unwrap(),
        };

        if input.coin[8] != PQ_FORMAT_0 || input.coin[9] != PQ_SCHEME_BONSAI {
            return Err(ParserError::from_str(
                "Unsupported PQ input format or scheme",
            ));
        }
        bonsai::check_tag(
            input.account,
            input.index,
            &input.public_key,
            tag.try_into().unwrap(),
        )
        .map_err(ParserError::from_sw)?;
        // The single-key script: push the public key, then OP_CHECKBONSAISIG.
        let mut commitment = [0u8; 32];
        let mut hasher = Blake2b_256::new();
        ok!(hasher.init_with_perso(ZCASH_PQ_COMMITMENT_PERSONALIZATION));
        ok!(hasher.update(&[PUBLIC_KEY_SIZE as u8])); // 40, one push opcode.
        ok!(hasher.update(&input.public_key));
        ok!(hasher.update(&[OP_CHECKBONSAISIG]));
        ok!(hasher.finalize(&mut commitment));
        if commitment[..] != input.coin[10..] {
            return Err(ParserError::from_str("PQ input coin does not pay its key"));
        }

        let value = ok!(Zatoshis::from_u64(u64::from_le_bytes(
            input.coin[..8].try_into().unwrap()
        )))
        .into_u64();
        ctx.tx_info.total_amount = ctx
            .tx_info
            .total_amount
            .checked_add(value)
            .ok_or_else(|| ParserError::from_str("PCZT input total out of range"))?;
        let hasher = &mut ctx.hashers.pq_effects_hasher;
        ok!(hasher.update(&input.prevout));
        ok!(hasher.update(&input.sequence.to_le_bytes()));
        debug!(
            "PCZT PQ input #{}: {} from key {}/{}",
            self.pq_inputs.len(),
            value,
            input.account,
            input.index
        );
        self.pq_inputs.push(input);

        if self.pq_inputs.len() == self.pq_input_count {
            self.state = PcztParserState::PqInputsDone;
        }
        Ok(())
    }

    /// S.4b of this transaction's v7 signature digests, over the coins its PQ inputs spend.
    pub(super) fn pq_spent_outputs_digest(&self) -> Result<[u8; 32], ParserError> {
        compute_v7_pq_spent_outputs_digest(self.pq_inputs.iter().map(|input| &input.coin[..]))
    }

    /// Records that PQ input `index`'s signature has started.
    pub fn note_pq_signed(&mut self, index: usize) {
        // `index` is below the input count, at most 8.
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
        let pq_spent_outputs_digest = self
            .pq_spent_outputs_digest()
            .map_err(|_| AppSW::TechnicalProblem)?;
        let digest = compute_v7_pq_signature_digest(
            tx_info,
            &pq_spent_outputs_digest,
            &input.prevout,
            &input.coin,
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
