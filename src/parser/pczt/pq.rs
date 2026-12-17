//! Post-quantum outputs of a ZIP 248 v7 transaction.
//!
//! A PQ output is not a script: it is a value, a format byte, a scheme byte and a 32-byte
//! commitment to the script that spends it. The PQ outputs end the v7 PCZT after the optional shielded
//! section and any PQ inputs.
//!
//! An optional setup tag proves ownership. A return qualifies as transparent change only when
//! this transaction spends the same authenticated external receiver at key index zero.

use super::*;
use crate::bonsai::{self, TAG_BYTES};
use crate::consts::MAX_PCZT_V7_OUTPUTS_NUMBER;
use crate::parser::compute::{V7Bundles, compute_v7_txid};
use crate::parser::personalization::{
    ZCASH_PQ_COMMITMENT_PERSONALIZATION, ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION,
};
use bech32::{Bech32m, Checksum, Hrp};
use ledger_device_sdk::hash::blake2::Blake2b_256;

/// The only PQ output format: the commitment is the BLAKE2b-256 hash of the committed script,
/// personalized with `ZcashIP273Script`.
pub(super) const PQ_FORMAT_0: u8 = 0;
/// Bonsai, the only scheme of format 0 this app shows.
pub(super) const PQ_SCHEME_BONSAI: u8 = 0x01;
const PQ_COMMITMENT_SIZE: usize = 32;
/// Value, format, scheme and commitment.
pub(super) const PQ_OUTPUT_SIZE: usize = 8 + 1 + 1 + PQ_COMMITMENT_SIZE;
pub(super) const PUBLIC_KEY_SIZE: usize = 2 * bonsai::N;
/// `OP_CHECKBONSAISIG`, which ends a single-key Bonsai script.
const OP_CHECKBONSAISIG: u8 = 0xba;
/// Follows an output that names no key.
const NO_KEY: u8 = 0;
/// Follows an output that names a key: then its account, index, public key and tag.
const KEY: u8 = 1;
/// Provisional ZIP 316 typecode of a PQ receiver, whose data is the scheme byte and commitment.
const UA_TYPECODE_PQ: u8 = 0x04;
/// Length of a PQ receiver's data: the scheme byte and the commitment.
const UA_PQ_RECEIVER_SIZE: usize = 1 + PQ_COMMITMENT_SIZE;
const UA_PADDING_SIZE: usize = 16;

impl PcztParser {
    /// Reads the PQ output count of a v7 transaction and adds it to the PQ effects digest, which
    /// the PQ input stage starts when there is one.
    #[inline(never)]
    pub(super) fn parse_pq_outputs_start(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        if !ctx.tx_info.is_v7 {
            return Err(ParserError::from_str("PQ outputs on a non-V7 transaction"));
        }

        let output_count: usize = ok!(CompactSize::read_t(&mut *reader));
        // Legacy transparent and retained shielded outputs already occupy review positions.
        if output_count > MAX_PCZT_V7_OUTPUTS_NUMBER.saturating_sub(ctx.tx_info.outputs.len()) {
            return Err(ParserError::from_str("Too many PCZT PQ outputs"));
        }
        // A swap pays the one transparent address Exchange asked for.
        if output_count != 0 && ctx.swap_params.is_some() {
            return Err(ParserError::from_str("PQ outputs in a swap"));
        }
        // Reserve the whole list before encoding addresses so growing the list cannot
        // fragment the contiguous space needed to draw the review.
        ctx.tx_info
            .outputs
            .try_reserve_exact(output_count)
            .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
        self.pq_output_count = output_count;
        self.pq_output_parsed_count = 0;
        self.outputs_reviewed = false;
        self.pczt_finished = false;

        // The PQ lists of the transparent effects: the inputs, then the outputs.
        let hasher = &mut ctx.hashers.pq_effects_hasher;
        if self.pq_input_count == 0 {
            ok!(hasher.init_with_perso(ZCASH_PQ_EFFECTS_HASH_PERSONALIZATION));
            ok!(CompactSize::write(hasher.as_writer(), 0));
        }
        ok!(CompactSize::write(hasher.as_writer(), output_count));

        self.state = if output_count == 0 {
            PcztParserState::PqOutputsDone
        } else {
            PcztParserState::WaitPqOutput
        };
        Ok(())
    }

    /// Reads and hashes one PQ output. A payment is shown by its `tu` address, while a verified
    /// return follows the same review and signing rules as legacy transparent change.
    #[inline(never)]
    pub(super) fn parse_pq_output(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
        reader: &mut ByteReader<'_>,
    ) -> Result<(), ParserError> {
        let mut output = [0u8; PQ_OUTPUT_SIZE];
        ok!(reader.read_exact(&mut output));
        let mut value = [0u8; 8];
        value.copy_from_slice(&output[..8]);
        let value = ok!(Zatoshis::from_u64(u64::from_le_bytes(value))).into_u64();
        let (format, scheme) = (output[8], output[9]);
        if format != PQ_FORMAT_0 || scheme != PQ_SCHEME_BONSAI {
            return Err(ParserError::from_str(
                "Unsupported PQ output format or scheme",
            ));
        }
        let mut commitment = [0u8; PQ_COMMITMENT_SIZE];
        commitment.copy_from_slice(&output[10..]);
        let tagged_account = match ok!(reader.read_u8()) {
            NO_KEY => None,
            KEY => {
                let (account, _, _) = read_pq_key(reader, &commitment)?;
                Some(account)
            }
            _ => return Err(ParserError::from_str("Bad PQ output key flag")),
        };
        let change_account = self.pq_change_account(&commitment)?;
        if let Some(account) = change_account {
            if ctx.tx_info.is_change_found {
                return Err(ParserError::from_str("Multiple change outputs detected"));
            }
            ctx.tx_info.is_change_found = true;

            // PQ outputs come last. Defer conflicts with shielded change until review so the
            // response to this packet reveals nothing about shielded output recognition.
            let hardened = account | !UNHARDENED_MASK;
            if ctx.tx_info.outputs.iter().any(|output| output.is_change)
                || ctx
                    .tx_info
                    .change_account
                    .is_some_and(|old| old != hardened)
            {
                self.output_refused = true;
            } else {
                // Every signing path checks this account before releasing a signature.
                ctx.tx_info.change_account = Some(hardened);
            }
        }

        ok!(ctx.hashers.pq_effects_hasher.update(&output));

        let address = pq_address(scheme, &commitment, ZCASH_NETWORK)?;
        debug!(
            "PCZT PQ output #{}: {} to {}",
            self.pq_output_parsed_count, value, &address
        );
        let own_account = change_account.or(tagged_account);
        ctx.tx_info.outputs.push(TxOutput {
            amount: value,
            address,
            is_change: change_account.is_some(),
            memo: None,
            pool: TxPool::Transparent,
            own_account,
            address_kind: if own_account.is_some() {
                OutputAddressKind::Owned
            } else {
                OutputAddressKind::Transparent
            },
        });
        self.total_output_amount = self
            .total_output_amount
            .checked_add(value)
            .ok_or_else(|| ParserError::from_str("PCZT output total out of range"))?;

        self.pq_output_parsed_count = self.pq_output_parsed_count.saturating_add(1);
        if self.pq_output_parsed_count == self.pq_output_count {
            self.state = PcztParserState::PqOutputsDone;
        }

        Ok(())
    }

    /// The review and txid use the same balances, once all bundle data has arrived.
    pub(super) fn finalize_pq_outputs(
        &mut self,
        ctx: &mut PcztParserCtx<'_>,
    ) -> Result<(), ParserError> {
        let mut pq_effects_digest = [0u8; 32];
        ok!(ctx
            .hashers
            .pq_effects_hasher
            .finalize(&mut pq_effects_digest));

        let inputs = ok!(Zatoshis::from_u64(ctx.tx_info.total_amount));
        let outputs = ok!(Zatoshis::from_u64(self.total_output_amount));
        let has_inputs = self.transparent_input_count > 0 || self.pq_input_count > 0;
        let has_outputs = self.transparent_output_count > 0 || self.pq_output_count > 0;
        // ZIP 248 counts enabled shielded sides only in nonempty bundles.
        if !(has_inputs || self.v7_shielded_spends_enabled)
            || !(has_outputs || self.v7_shielded_outputs_enabled)
        {
            return Err(ParserError::from_str("Missing V7 input or output"));
        }
        if !has_inputs {
            // Without a public input ZIP 248 omits lock time from the signed effects.
            ctx.tx_info.locktime = 0;
        }
        let has_transparent = has_inputs || has_outputs;
        let transparent = i64::from(zcash_protocol::value::ZatBalance::from(inputs))
            - i64::from(zcash_protocol::value::ZatBalance::from(outputs));
        for balance in [self.orchard_value_balance, self.ironwood_value_balance] {
            ok!(Zatoshis::from_u64(balance.unsigned_abs()));
        }
        let bundles = V7Bundles {
            transparent: has_transparent.then_some(transparent),
            has_inputs,
            orchard: self
                .has_orchard_bundle
                .then_some(self.orchard_value_balance),
            ironwood: self
                .has_ironwood_bundle
                .then_some(self.ironwood_value_balance),
            fee: self.transaction_fee(ctx.tx_info)?,
        };
        compute_v7_txid(ctx.tx_info, &pq_effects_digest, bundles)?;
        self.review_outputs(ctx)
    }
}

/// Reads the account, index and public key of a spent coin or owned output.
/// The setup tag must authenticate the key and the coin must pay its single-key script.
pub(super) fn read_pq_key(
    reader: &mut ByteReader<'_>,
    commitment: &[u8],
) -> Result<(u32, u32, [u8; PUBLIC_KEY_SIZE]), ParserError> {
    let mut account = [0; 4];
    let mut index = [0; 4];
    let mut public_key = [0; PUBLIC_KEY_SIZE];
    let mut tag = [0; TAG_BYTES];
    ok!(reader.read_exact(&mut account));
    ok!(reader.read_exact(&mut index));
    ok!(reader.read_exact(&mut public_key));
    ok!(reader.read_exact(&mut tag));

    let account = u32::from_be_bytes(account);
    let index = u32::from_be_bytes(index);
    bonsai::check_tag(account, index, &public_key, &tag).map_err(ParserError::from_sw)?;
    if single_key_commitment(&public_key)? != commitment {
        return Err(ParserError::from_str("PQ coin does not pay its key"));
    }
    Ok((account, index, public_key))
}

/// The commitment of a single-key Bonsai script: BLAKE2b-256, personalized with
/// `ZcashIP273Script`, of a push of `public_key`, then `OP_CHECKBONSAISIG`.
pub(super) fn single_key_commitment(
    public_key: &[u8; PUBLIC_KEY_SIZE],
) -> Result<[u8; PQ_COMMITMENT_SIZE], ParserError> {
    let mut commitment = [0u8; PQ_COMMITMENT_SIZE];
    let mut hasher = Blake2b_256::new();
    ok!(hasher.init_with_perso(ZCASH_PQ_COMMITMENT_PERSONALIZATION));
    ok!(hasher.update(&[PUBLIC_KEY_SIZE as u8])); // 40, one push opcode.
    ok!(hasher.update(public_key));
    ok!(hasher.update(&[OP_CHECKBONSAISIG]));
    ok!(hasher.finalize(&mut commitment));
    Ok(commitment)
}

/// Encodes a Revision 2 unified address holding one PQ receiver, the way the wallet shows it.
/// `zcash_address` reads typecode 0x04 as an unknown shielded item and would pick the `zu`
/// prefix, so the container is built here: the raw item, the HRP padding, F4Jumble, then
/// Bech32m with ZIP 316's length limit.
fn pq_address(
    scheme: u8,
    commitment: &[u8; PQ_COMMITMENT_SIZE],
    network: NetworkType,
) -> Result<String, ParserError> {
    let hrp = match network {
        NetworkType::Main => "tu",
        NetworkType::Test => "tutest",
        NetworkType::Regtest => "turegtest",
    };
    const RECEIVER_END: usize = 2 + UA_PQ_RECEIVER_SIZE;
    let mut raw = [0u8; RECEIVER_END + UA_PADDING_SIZE];
    // Typecode and length are below 253, so each compactSize is one byte.
    raw[..3].copy_from_slice(&[UA_TYPECODE_PQ, UA_PQ_RECEIVER_SIZE as u8, scheme]);
    raw[3..RECEIVER_END].copy_from_slice(commitment);
    raw[RECEIVER_END..][..hrp.len()].copy_from_slice(hrp.as_bytes());

    f4jumble::f4jumble_mut(&mut raw)
        .map_err(|_| ParserError::from_str("PQ address outside the F4Jumble lengths"))?;
    let hrp = Hrp::parse_unchecked(hrp);
    let length = bech32::encoded_length::<Bech32mZip316>(hrp, &raw)
        .map_err(|_| ParserError::from_str("PQ address length out of range"))?;
    let mut address = String::new();
    address
        .try_reserve_exact(length)
        .map_err(|_| ParserError::from_sw(AppSW::NotEnoughMemorySpace))?;
    bech32::encode_to_fmt::<Bech32mZip316, _>(&mut address, hrp, &raw)
        .map_err(|_| ParserError::from_str("PQ address encoding failed"))?;
    Ok(address)
}

/// Bech32m with the code length ZIP 316 allows, as `zcash_address` defines it.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32mZip316 {}
impl Checksum for Bech32mZip316 {
    type MidstateRepr = <Bech32m as Checksum>::MidstateRepr;
    const CODE_LENGTH: usize = 4194368;
    const CHECKSUM_LENGTH: usize = Bech32m::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32m::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32m::TARGET_RESIDUE;
}

#[cfg(test)]
mod tests {
    use super::{PQ_SCHEME_BONSAI, pq_address};
    use ledger_device_sdk::testing::TestType;
    use zcash_protocol::consensus::NetworkType;

    /// The `pq_only` case of Common's `pq_ua_lookup_vectors.json`, written by an encoder
    /// independent of this one.
    #[test_case]
    const PQ_ADDRESS_MATCHES_COMMON_VECTOR: TestType = TestType {
        modname: module_path!(),
        name: "pq_address_matches_common_vector",
        f: || {
            let mut commitment = [0u8; 32];
            for (byte, value) in commitment.iter_mut().zip(0x20u8..) {
                *byte = value;
            }
            let address = pq_address(PQ_SCHEME_BONSAI, &commitment, NetworkType::Main);
            let expected = "tu1yweadkt6xp0s309relwhm44njehv35xdy64edhdmt9kwezxzyl3ecd6xnr3tapsgwqfv8u3j4dserc6h8ctuvh58";
            if !matches!(address.as_deref(), Ok(address) if address == expected) {
                return Err(());
            }
            Ok(())
        },
    };
}
